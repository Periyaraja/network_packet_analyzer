"""htop-style horizontal block meter rendering for the top telemetry header."""

from __future__ import annotations

from src.utils.time_utils import format_bytes


def render_bar(
    ratio: float,
    width: int = 18,
    color: str = "#4ade80",
    nocolor: bool = False,
) -> str:
    """Render an htop-style meter bar using Rich markup without bracket-escape bugs."""
    clamped = max(0.0, min(1.0, ratio))
    filled = int(round(clamped * width))
    empty = width - filled
    full_ch = "|" * filled
    pad_ch = " " * empty
    if nocolor:
        return f"\\[{full_ch}{pad_ch}]"
    return f"\\[[{color}]{full_ch}[/]{pad_ch}]"


def render_meter_rows(
    *,
    analysis: dict | None,
    comparison: dict | None,
    live_stats: object | None,
    nocolor: bool = False,
    width: int = 16,
) -> tuple[str, str, str]:
    """Return 3 compact htop-style telemetry meter lines (Rich markup safe)."""
    an = analysis or {}
    meta = an.get("metadata") or {}
    dns = an.get("dns_summary") or {}
    findings = an.get("findings") or []
    protos = an.get("protocol_counts") or {}
    diffs = (comparison or {}).get("diffs") or []

    if live_stats is not None and getattr(live_stats, "running", False):
        pkts = int(getattr(live_stats, "packets_captured", 0))
        prate = float(getattr(live_stats, "pkt_rate", 0.0))
        brate = float(getattr(live_stats, "byte_rate", 0.0))
        lp = getattr(live_stats, "protocol_counts", {}) or {}
        total_p = max(1, pkts)
        tcp_share = lp.get("TCP", 0) / total_p
        dns_share = lp.get("DNS", 0) / total_p
        nxd = 0
        pkt_label = f"{pkts:>5} LIVE"
        rate_label = f"{prate:5.1f} p/s  {format_bytes(int(brate))}/s"
    else:
        pkts = int(meta.get("ip_packet_count", 0))
        byt = int(meta.get("total_wire_bytes", 0))
        dur = float(meta.get("duration_seconds", 0.0) or 0.0)
        prate = float(an.get("packet_rate_per_sec", 0.0) or (pkts / dur if dur > 0 else 0.0))
        brate = float(an.get("bytes_per_sec", 0.0) or (byt / dur if dur > 0 else 0.0))
        total_p = max(1, pkts)
        tcp_share = protos.get("TCP", 0) / total_p
        dns_share = protos.get("DNS", 0) / total_p
        nxd = int(dns.get("nxdomain_total", 0))
        flows_n = len(an.get("flows", []))
        pkt_label = f"{pkts:>5} pkt / {flows_n} flw"
        rate_label = f"{prate:5.1f} p/s  {format_bytes(int(brate))}/s"

    high_n = sum(1 for f in findings if f.get("severity") == "high")
    med_n = sum(1 for f in findings if f.get("severity") == "medium")
    low_n = sum(1 for f in findings if f.get("severity") == "low")
    alert_ratio = min(1.0, (high_n * 3 + med_n * 2 + low_n) / 15.0)
    alert_color = "#f87171" if high_n else ("#fbbf24" if med_n else "#4ade80")
    diff_ratio = min(1.0, len(diffs) / 10.0)

    def _lbl(name: str) -> str:
        return f"{name:<4}" if nocolor else f"[bold #38bdf8]{name:<4}[/]"

    row1 = (
        f" {_lbl('PKT')} {render_bar(min(1.0, pkts / 500.0), width, '#4ade80', nocolor)} {pkt_label:<20}"
        f"  {_lbl('TCP')} {render_bar(tcp_share, width, '#38bdf8', nocolor)} {tcp_share * 100:5.1f}%"
    )
    row2 = (
        f" {_lbl('RATE')} {render_bar(min(1.0, prate / 50.0), width, '#4ade80', nocolor)} {rate_label:<20}"
        f"  {_lbl('DNS')} {render_bar(dns_share, width, '#fbbf24' if nxd else '#38bdf8', nocolor)} {dns_share * 100:5.1f}% ({nxd} NXD)"
    )
    row3 = (
        f" {_lbl('ALRT')} {render_bar(alert_ratio, width, alert_color, nocolor)} {high_n}H {med_n}M {low_n}L{' ' * 12}"
        f"  {_lbl('DIFF')} {render_bar(diff_ratio, width, '#fbbf24' if diffs else '#4ade80', nocolor)} {len(diffs):>2}/10 dims"
    )
    return row1, row2, row3
