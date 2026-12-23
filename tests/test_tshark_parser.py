"""Unit tests for TShark field line parser and command construction (no shell=True)."""

from __future__ import annotations

import unittest

from src.models import TCP_ACK, TCP_SYN
from src.parsing.base import BackendReadStats
from src.parsing.tshark_backend import TSHARK_FIELDS, build_tshark_field_args, parse_tshark_line


class TestTSharkParser(unittest.TestCase):
    def test_build_args_disables_name_resolution_and_uses_argv_list(self) -> None:
        args = build_tshark_field_args(["-r", "sample.pcap"])
        self.assertEqual(args[0], "tshark")
        self.assertIn("-n", args)
        self.assertIn("-T", args)
        self.assertIn("fields", args)
        self.assertEqual(args.count("-e"), len(TSHARK_FIELDS))

    def test_parse_tcp_syn_ack_line(self) -> None:
        cols = [""] * len(TSHARK_FIELDS)
        cols[0] = "42"
        cols[1] = "1700000001.250000"
        cols[2] = "74"
        cols[3] = "74"
        cols[4] = "10.0.0.5"
        cols[5] = "192.168.1.10"
        cols[8] = "443"
        cols[9] = "51234"
        cols[10] = "0x0012"
        cols[15] = "TCP"
        stats = BackendReadStats()
        pkt = parse_tshark_line("\t".join(cols), stats=stats)
        self.assertIsNotNone(pkt)
        assert pkt is not None
        self.assertEqual(pkt.packet_number, 42)
        self.assertEqual(pkt.src_ip, "10.0.0.5")
        self.assertEqual(pkt.src_port, 443)
        self.assertEqual(pkt.dst_port, 51234)
        self.assertEqual(pkt.tcp_flags, TCP_SYN | TCP_ACK)
        self.assertEqual(pkt.tcp_flags_str, "SA")
        self.assertEqual(stats.total_frames_seen, 1)

    def test_parse_dns_response_with_multiple_answers(self) -> None:
        cols = [""] * len(TSHARK_FIELDS)
        cols[0] = "7"
        cols[1] = "1700000002.5"
        cols[2] = "120"
        cols[3] = "120"
        cols[4] = "192.168.1.1"
        cols[5] = "192.168.1.10"
        cols[11] = "53"
        cols[12] = "54000"
        cols[15] = "DNS"
        cols[16] = "Example.COM."
        cols[17] = "1"
        cols[18] = "1"
        cols[19] = "0"
        cols[20] = "300"
        cols[21] = "93.184.216.34,93.184.216.35"
        cols[23] = "0x1a2b"
        pkt = parse_tshark_line("\t".join(cols))
        assert pkt is not None
        self.assertEqual(pkt.dns_query, "example.com")
        self.assertEqual(pkt.dns_qtype, "A")
        self.assertTrue(pkt.dns_is_response)
        self.assertEqual(pkt.dns_rcode_name, "NOERROR")
        self.assertEqual(pkt.dns_answers, ("93.184.216.34", "93.184.216.35"))
        self.assertEqual(pkt.dns_txid, 0x1A2B)


if __name__ == "__main__":
    unittest.main()
