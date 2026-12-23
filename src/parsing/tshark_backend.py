"""Primary streaming TShark dissection backend.

Delegates L2-L7 protocol dissection to Wireshark's TShark binary using argv lists
(no shell invocation), `-n` (no external name resolution), and line-by-line stdout
streaming so large PCAPs remain bounded in memory.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Iterator

from src.models import PacketRecord, parse_tcp_flags_str
from src.parsing.base import BackendReadStats
from src.utils.logging_setup import get_logger

logger = get_logger("npa.parsing.tshark")

TSHARK_FIELDS: tuple[str, ...] = (
    "frame.number",
    "frame.time_epoch",
    "frame.cap_len",
    "frame.len",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "tcp.flags",
    "udp.srcport",
    "udp.dstport",
    "icmp.type",
    "icmpv6.type",
    "_ws.col.Protocol",
    "dns.qry.name",
    "dns.qry.type",
    "dns.flags.response",
    "dns.flags.rcode",
    "dns.resp.ttl",
    "dns.a",
    "dns.aaaa",
    "dns.id",
    "_ws.malformed",
)

DNS_QTYPE_NAMES: dict[str, str] = {
    "1": "A",
    "2": "NS",
    "5": "CNAME",
    "6": "SOA",
    "12": "PTR",
    "15": "MX",
    "16": "TXT",
    "28": "AAAA",
    "33": "SRV",
    "65": "HTTPS",
    "255": "ANY",
}


def _first_non_empty(raw: str) -> str:
    if not raw:
        return ""
    return raw.split(",", 1)[0].strip()


def _safe_int(raw: str, base: int = 10) -> int | None:
    token = _first_non_empty(raw)
    if not token:
        return None
    try:
        if token.lower().startswith("0x"):
            return int(token, 16)
        return int(token, base)
    except ValueError:
        return None


def _safe_float(raw: str) -> float | None:
    token = _first_non_empty(raw)
    if not token:
        return None
    try:
        return float(token)
    except ValueError:
        return None


def _parse_bool_flag(raw: str) -> bool | None:
    token = _first_non_empty(raw).lower()
    if not token:
        return None
    if token in ("1", "true", "yes"):
        return True
    if token in ("0", "false", "no"):
        return False
    return None


def build_tshark_field_args(extra: list[str]) -> list[str]:
    args = [
        "tshark",
        "-n",
        "-T",
        "fields",
        "-E",
        "header=n",
        "-E",
        "separator=\t",
        "-E",
        "quote=n",
        "-E",
        "aggregator=,",
    ]
    for fld in TSHARK_FIELDS:
        args.extend(["-e", fld])
    args.extend(extra)
    return args


def parse_tshark_line(line: str, stats: BackendReadStats | None = None) -> PacketRecord | None:
    """Parse one tab-separated TShark `-T fields` row into a normalized PacketRecord."""
    cols = line.rstrip("\r\n").split("\t")
    if len(cols) < len(TSHARK_FIELDS):
        cols.extend([""] * (len(TSHARK_FIELDS) - len(cols)))

    (
        frame_num_s,
        epoch_s,
        cap_len_s,
        wire_len_s,
        ip_src,
        ip_dst,
        ipv6_src,
        ipv6_dst,
        tcp_sport,
        tcp_dport,
        tcp_flags_s,
        udp_sport,
        udp_dport,
        icmp_type,
        icmpv6_type,
        col_proto,
        dns_qname,
        dns_qtype_raw,
        dns_is_resp_raw,
        dns_rcode_raw,
        dns_ttl_raw,
        dns_a_raw,
        dns_aaaa_raw,
        dns_id_raw,
        malformed_flag,
    ) = cols[: len(TSHARK_FIELDS)]

    frame_num = _safe_int(frame_num_s)
    timestamp = _safe_float(epoch_s)
    if frame_num is None or timestamp is None:
        if stats is not None:
            stats.malformed_count += 1
        return None

    if stats is not None:
        stats.total_frames_seen += 1
        if malformed_flag.strip():
            stats.malformed_count += 1

    cap_len = _safe_int(cap_len_s) or 0
    wire_len = _safe_int(wire_len_s) or cap_len
    truncated = wire_len > cap_len > 0
    if truncated and stats is not None:
        stats.truncated_packets += 1

    src_ip = _first_non_empty(ip_src) or _first_non_empty(ipv6_src)
    dst_ip = _first_non_empty(ip_dst) or _first_non_empty(ipv6_dst)
    if not src_ip or not dst_ip:
        if stats is not None:
            stats.non_ip_count += 1
        return None

    src_port: int | None = None
    dst_port: int | None = None
    l4_proto = ""
    tcp_flags = 0

    if _first_non_empty(tcp_sport) or _first_non_empty(tcp_dport):
        l4_proto = "TCP"
        src_port = _safe_int(tcp_sport)
        dst_port = _safe_int(tcp_dport)
        tcp_flags = parse_tcp_flags_str(_first_non_empty(tcp_flags_s))
    elif _first_non_empty(udp_sport) or _first_non_empty(udp_dport):
        l4_proto = "UDP"
        src_port = _safe_int(udp_sport)
        dst_port = _safe_int(udp_dport)
    elif _first_non_empty(icmp_type):
        l4_proto = "ICMP"
    elif _first_non_empty(icmpv6_type):
        l4_proto = "ICMPv6"

    col_proto_clean = _first_non_empty(col_proto).upper()
    dns_query = _first_non_empty(dns_qname).rstrip(".").lower() or None
    dns_qtype_token = _first_non_empty(dns_qtype_raw)
    dns_qtype = DNS_QTYPE_NAMES.get(dns_qtype_token, dns_qtype_token or None) if dns_qtype_token else None
    dns_is_response = _parse_bool_flag(dns_is_resp_raw)
    dns_rcode = _safe_int(dns_rcode_raw) if dns_is_response else None
    dns_ttl = _safe_int(dns_ttl_raw)
    answers: list[str] = []
    for raw_ans in (dns_a_raw, dns_aaaa_raw):
        for item in raw_ans.split(","):
            val = item.strip()
            if val and val not in answers:
                answers.append(val)
    dns_txid = _safe_int(dns_id_raw)

    app_proto: str | None = None
    if dns_query is not None or col_proto_clean == "DNS":
        app_proto = "DNS"
    elif col_proto_clean and col_proto_clean not in ("TCP", "UDP", "ICMP", "ICMPV6", "IP", "IPV4", "IPV6"):
        app_proto = col_proto_clean

    protocol = app_proto if app_proto == "DNS" else (l4_proto or col_proto_clean or "OTHER")

    info_parts: list[str] = []
    if dns_query:
        kind = "resp" if dns_is_response else "query"
        info_parts.append(f"DNS {kind} {dns_qtype or ''} {dns_query}".strip())
    elif l4_proto == "TCP" and tcp_flags:
        from src.models import format_tcp_flags
        info_parts.append(f"TCP [{format_tcp_flags(tcp_flags)}]")
    elif col_proto_clean:
        info_parts.append(col_proto_clean)

    return PacketRecord(
        packet_number=frame_num,
        timestamp=timestamp,
        length=cap_len,
        wire_length=wire_len,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        l4_protocol=l4_proto or protocol,
        tcp_flags=tcp_flags,
        app_protocol=app_proto,
        dns_query=dns_query,
        dns_qtype=dns_qtype,
        dns_is_response=dns_is_response,
        dns_rcode=dns_rcode,
        dns_ttl=dns_ttl,
        dns_answers=tuple(answers),
        dns_txid=dns_txid,
        info=" ".join(info_parts),
        truncated=truncated,
    )


class TSharkBackend:
    """Streams packets from a PCAP/PCAPNG file using Wireshark's TShark."""

    name = "tshark"
    is_limited = False

    def is_available(self) -> bool:
        return shutil.which("tshark") is not None

    def iter_packets(
        self,
        pcap_path: Path,
        display_filter: str | None = None,
        max_packets: int = 0,
        stats: BackendReadStats | None = None,
    ) -> Iterator[PacketRecord]:
        tshark_bin = shutil.which("tshark")
        if not tshark_bin:
            raise RuntimeError("TShark executable not found in PATH.")

        extra = ["-r", str(pcap_path.resolve())]
        if display_filter and display_filter.strip():
            extra.extend(["-Y", display_filter.strip()])
        if max_packets > 0:
            extra.extend(["-c", str(max_packets)])

        cmd = build_tshark_field_args(extra)
        cmd[0] = tshark_bin

        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        yielded = 0
        try:
            if proc.stdout is None:
                raise RuntimeError("Failed to open TShark stdout pipe.")
            for line in proc.stdout:
                if not line.strip():
                    continue
                pkt = parse_tshark_line(line, stats=stats)
                if pkt is not None:
                    yield pkt
                    yielded += 1
                    if max_packets > 0 and yielded >= max_packets:
                        break
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
            stderr_text = ""
            if proc.stderr is not None:
                try:
                    stderr_text = proc.stderr.read().strip()
                except Exception:
                    stderr_text = ""
                proc.stderr.close()
            if proc.stdout is not None:
                proc.stdout.close()
            if stderr_text and stats is not None:
                for msg in stderr_text.splitlines():
                    cleaned = msg.strip()
                    if cleaned and "Running as user" not in cleaned:
                        stats.warnings.append(f"tshark: {cleaned}")
            if proc.returncode not in (0, None, -15) and yielded == 0 and stderr_text:
                logger.warning("TShark exited with code %s: %s", proc.returncode, stderr_text)
                if "appears to have been cut short" in stderr_text.lower() or "damaged" in stderr_text.lower():
                    if stats is not None:
                        stats.malformed_count += 1
                elif stats is not None and "isn't a capture file" in stderr_text.lower():
                    raise ValueError(f"Invalid or unsupported capture file: {stderr_text}")
