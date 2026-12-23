"""Terminal output formatters with Rich enhancement and clean plain-text SSH fallback."""

from __future__ import annotations

import io
import sys
from typing import Any, TextIO

from src.models import AnalysisResult, BehaviourComparisonResult
from src.ui.theme import color_enabled, has_rich, severity_rich_style, severity_tag
from src.utils.dependency_check_efficient import DependencyReport, Status
from src.utils.time_utils import format_bytes, format_duration


def _use_rich(no_color: bool = False) -> bool:
    return has_rich() and color_enabled(no_color)


def _plain_table(headers: list[str], rows: list[list[str]], max_col: int = 44) -> str:
    if not rows:
        return "(none)"
    clipped = [[str(c)[:max_col] for c in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in clipped:
        for i, cell in enumerate(row):
            if i < len(widths):
                widths[i] = max(widths[i], len(cell))
    sep = "  "
    hdr = sep.join(h.ljust(widths[i]) for i, h in enumerate(headers))
    rule = sep.join("-" * widths[i] for i in range(len(headers)))
    body = [sep.join(row[i].ljust(widths[i]) for i in range(len(headers))) for row in clipped]
    return "\n".join([hdr, rule, *body])


def format_doctor_report(report: DependencyReport, no_color: bool = False, stream: TextIO | None = None) -> None:
    out = stream or sys.stdout
    ok, missing, warnings = report.summary()

    if _use_rich(no_color) and out is sys.stdout:
        from rich.console import Console
        from rich.table import Table

        console = Console(no_color=no_color)
        table = Table(title="npa doctor — Environment & Capture Readiness", border_style="#2a3441")
        table.add_column("Status", width=9)
        table.add_column("Component")
        table.add_column("Version / Path")
        table.add_column("Notes")
        for r in report.results:
            if r.status == Status.OK:
                st = "[#4ade80]OK[/]"
            elif r.status == Status.MISSING:
                st = "[#f87171]MISSING[/]"
            else:
                st = "[#fbbf24]WARN[/]"
            detail = r.version or r.path or "-"
            table.add_row(st, r.name, detail, r.message.replace("\n", " | ") if r.message else "")
        console.print(table)
        console.print(f"Summary: {ok} OK, {missing} Missing, {warnings} Warnings")
        return

    out.write("npa doctor — Environment & Capture Readiness\n")
    out.write("=" * 68 + "\n")
    rows = []
    for r in report.results:
        st = {"OK": "[+]", "MISSING": "[-]", "WARNING": "[!]"}[r.status.value]
        detail = r.version or r.path or "-"
        note = r.message.replace("\n", " | ") if r.message else ""
        rows.append([st, r.name, detail, note])
    out.write(_plain_table(["Status", "Component", "Version/Path", "Notes"], rows, max_col=240) + "\n")
    out.write(f"\nSummary: {ok} OK, {missing} Missing, {warnings} Warnings\n")


def format_analysis_result(
    result: AnalysisResult,
    case_id: str | None = None,
    no_color: bool = False,
    stream: TextIO | None = None,
) -> None:
    out = stream or sys.stdout
    meta = result.metadata

    if _use_rich(no_color) and out is sys.stdout:
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table

        console = Console(no_color=no_color)
        summary_lines = [
            f"File: {meta.filename}  |  SHA-256: {meta.sha256[:16]}...{meta.sha256[-8:]}",
            f"Backend: {meta.backend_name}" + (" [limited]" if meta.backend_is_limited else ""),
            f"Packets: {meta.ip_packet_count} IP ({meta.packet_count} frames, {meta.malformed_count} malformed)  |  "
            f"Duration: {format_duration(meta.duration_seconds)}  |  Volume: {format_bytes(meta.total_wire_bytes)}",
            f"Flows: {len(result.flows)}  |  Endpoints: {len(result.endpoints)}  |  "
            f"DNS Queries: {result.dns_summary.total_queries}  |  Findings: {len(result.findings)}",
            f"Profile: {result.profile_name}  |  Rate: {result.packet_rate_per_sec:.2f} pkts/s, {result.bytes_per_sec:.0f} B/s",
        ]
        if case_id:
            summary_lines.append(f"Saved Case ID: {case_id}")
        console.print(Panel("\n".join(summary_lines), title="npa analyze — Capture Summary", border_style="#2a3441"))

        if result.warnings:
            for w in result.warnings:
                console.print(f"[#fbbf24]WARN:[/] {w}")

        proto_tbl = Table(title="Protocol Distribution", border_style="#2a3441")
        proto_tbl.add_column("Protocol")
        proto_tbl.add_column("Packets", justify="right")
        proto_tbl.add_column("Share", justify="right")
        total = max(1, meta.ip_packet_count)
        for p, cnt in list(result.protocol_counts.items())[:10]:
            proto_tbl.add_row(p, str(cnt), f"{(cnt / total) * 100:.1f}%")
        console.print(proto_tbl)

        if result.findings:
            f_tbl = Table(title=f"Findings ({len(result.findings)})", border_style="#2a3441")
            f_tbl.add_column("Sev", width=6)
            f_tbl.add_column("ID", width=15)
            f_tbl.add_column("Rule")
            f_tbl.add_column("Title")
            f_tbl.add_column("Conf", width=7)
            for f in result.findings:
                style = severity_rich_style(f.severity)
                f_tbl.add_row(f"[{style}]{severity_tag(f.severity)}[/]", f.finding_id, f.rule_id, f.title, f.confidence)
            console.print(f_tbl)
            for f in result.findings[:10]:
                console.print(f"\n[bold]{f.finding_id}[/] — {f.title}")
                console.print(f"  OBSERVATION: {f.observation}")
                console.print(f"  INFERENCE:   {f.inference}")
                console.print(f"  ALTERNATIVE: {f.alternative_explanation}")
                console.print(f"  UNKNOWN:     {f.unknown}")
                console.print(f"  EVIDENCE:    pkts={f.evidence.packet_numbers[:12]} flows={f.evidence.flow_ids[:6]}")
        else:
            console.print("[#4ade80]No rule findings triggered under this profile.[/]")
        return

    buf = io.StringIO()
    buf.write("npa analyze — Capture Summary\n")
    buf.write("=" * 68 + "\n")
    buf.write(f"File:        {meta.filename}\n")
    buf.write(f"SHA-256:     {meta.sha256}\n")
    buf.write(f"Backend:     {meta.backend_name}{' [LIMITED]' if meta.backend_is_limited else ''}\n")
    buf.write(f"Profile:     {result.profile_name} (ruleset v{result.ruleset_version})\n")
    buf.write(f"Packets:     {meta.ip_packet_count} IP ({meta.packet_count} frames, {meta.malformed_count} malformed)\n")
    buf.write(f"Duration:    {format_duration(meta.duration_seconds)}\n")
    buf.write(f"Volume:      {format_bytes(meta.total_wire_bytes)} ({result.bytes_per_sec:.0f} B/s, {result.packet_rate_per_sec:.2f} pkts/s)\n")
    buf.write(f"Flows:       {len(result.flows)} | Endpoints: {len(result.endpoints)} | DNS queries: {result.dns_summary.total_queries}\n")
    if case_id:
        buf.write(f"Case ID:     {case_id}\n")
    for w in result.warnings:
        buf.write(f"WARN: {w}\n")

    buf.write("\nProtocols:\n")
    total = max(1, meta.ip_packet_count)
    buf.write(
        _plain_table(
            ["Protocol", "Packets", "Share"],
            [[p, str(c), f"{(c / total) * 100:.1f}%"] for p, c in list(result.protocol_counts.items())[:10]],
        )
        + "\n"
    )

    buf.write(f"\nFindings ({len(result.findings)}):\n")
    if result.findings:
        for f in result.findings:
            buf.write(f"\n[{severity_tag(f.severity)}] {f.finding_id} ({f.rule_id}, conf={f.confidence}) — {f.title}\n")
            buf.write(f"  OBSERVATION: {f.observation}\n")
            buf.write(f"  INFERENCE:   {f.inference}\n")
            buf.write(f"  ALTERNATIVE: {f.alternative_explanation}\n")
            buf.write(f"  UNKNOWN:     {f.unknown}\n")
            buf.write(f"  EVIDENCE:    pkts={f.evidence.packet_numbers[:12]} flows={f.evidence.flow_ids[:6]}\n")
    else:
        buf.write("  No rule findings triggered under this profile.\n")
    out.write(buf.getvalue())


def format_comparison_result(
    comp: BehaviourComparisonResult,
    case_id: str | None = None,
    no_color: bool = False,
    stream: TextIO | None = None,
) -> None:
    out = stream or sys.stdout

    if _use_rich(no_color) and out is sys.stdout:
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table

        console = Console(no_color=no_color)
        compat_color = "#4ade80" if comp.compatible else "#f87171"
        lines = [
            f"Baseline:      {comp.baseline_meta.filename} (sha256:{comp.baseline_meta.sha256[:12]}..., {comp.baseline_meta.ip_packet_count} pkts, {format_duration(comp.baseline_meta.duration_seconds)})",
            f"Investigation: {comp.investigation_meta.filename} (sha256:{comp.investigation_meta.sha256[:12]}..., {comp.investigation_meta.ip_packet_count} pkts, {format_duration(comp.investigation_meta.duration_seconds)})",
            f"Compatibility: [{compat_color}]{comp.compatibility_summary}[/]",
            f"Diffs Found:   {len(comp.diffs)}  |  Profile: {comp.profile_name}",
        ]
        if case_id:
            lines.append(f"Saved Case ID: {case_id}")
        console.print(Panel("\n".join(lines), title="Network Behaviour Casebook Comparison", border_style="#2a3441"))

        sg_tbl = Table(title="Comparison Safeguards", border_style="#2a3441")
        sg_tbl.add_column("Safeguard")
        sg_tbl.add_column("Status", width=13)
        sg_tbl.add_column("Metric")
        sg_tbl.add_column("Detail")
        for s in comp.safeguards:
            st_color = "#4ade80" if s.status == "ok" else ("#f87171" if s.status == "incompatible" else "#fbbf24")
            sg_tbl.add_row(s.name, f"[{st_color}]{s.status.upper()}[/]", s.metric, s.detail)
        console.print(sg_tbl)

        if comp.diffs:
            for d in comp.diffs:
                style = severity_rich_style(d.severity)
                console.print(f"\n[{style}][{severity_tag(d.severity)}][/] [bold]{d.diff_id}[/] [{d.category}] — {d.title} (conf={d.confidence})")
                console.print(f"  BASELINE:      {d.baseline_observation}")
                console.print(f"  INVESTIGATION: {d.investigation_observation}")
                console.print(f"  DELTA:         {d.measured_difference}")
                console.print(f"  WINDOW:        {d.time_window}")
                console.print(f"  OBSERVATION:   {d.observation}")
                console.print(f"  INFERENCE:     {d.inference}")
                console.print(f"  ALTERNATIVE:   {d.alternative_explanation}")
                console.print(f"  UNKNOWN:       {d.unknown}")
                console.print(f"  PACKETS:       base={d.baseline_packet_refs[:10]} inc={d.investigation_packet_refs[:10]}")
        else:
            console.print("[#4ade80]No behavioural differences exceeded the configured thresholds.[/]")
        return

    buf = io.StringIO()
    buf.write("Network Behaviour Casebook Comparison\n")
    buf.write("=" * 68 + "\n")
    buf.write(f"Baseline:      {comp.baseline_meta.filename} ({comp.baseline_meta.ip_packet_count} pkts, {format_duration(comp.baseline_meta.duration_seconds)})\n")
    buf.write(f"Investigation: {comp.investigation_meta.filename} ({comp.investigation_meta.ip_packet_count} pkts, {format_duration(comp.investigation_meta.duration_seconds)})\n")
    buf.write(f"Compatibility: {comp.compatibility_summary}\n")
    if case_id:
        buf.write(f"Case ID:       {case_id}\n")
    buf.write("\nSafeguards:\n")
    buf.write(
        _plain_table(
            ["Safeguard", "Status", "Metric", "Detail"],
            [[s.name, s.status.upper(), s.metric, s.detail] for s in comp.safeguards],
            max_col=50,
        )
        + "\n"
    )
    buf.write(f"\nBehavioural Differences ({len(comp.diffs)}):\n")
    if not comp.diffs:
        buf.write("  No behavioural differences exceeded configured thresholds.\n")
    for d in comp.diffs:
        buf.write(f"\n[{severity_tag(d.severity)}] {d.diff_id} [{d.category}] — {d.title} (conf={d.confidence})\n")
        buf.write(f"  BASELINE:      {d.baseline_observation}\n")
        buf.write(f"  INVESTIGATION: {d.investigation_observation}\n")
        buf.write(f"  DELTA:         {d.measured_difference}\n")
        buf.write(f"  WINDOW:        {d.time_window}\n")
        buf.write(f"  OBSERVATION:   {d.observation}\n")
        buf.write(f"  INFERENCE:     {d.inference}\n")
        buf.write(f"  ALTERNATIVE:   {d.alternative_explanation}\n")
        buf.write(f"  UNKNOWN:       {d.unknown}\n")
        buf.write(f"  PACKETS:       base={d.baseline_packet_refs[:10]} inc={d.investigation_packet_refs[:10]}\n")
    out.write(buf.getvalue())


def format_case_detail(case_data: dict[str, Any], stream: TextIO | None = None) -> None:
    out = stream or sys.stdout
    out.write(f"Case {case_data['case_id']} — {case_data['title']}\n")
    out.write("=" * 68 + "\n")
    out.write(f"Status:   {case_data['status']} | Profile: {case_data['profile_name']}\n")
    out.write(f"Updated:  {case_data['updated_at']}\n")
    if case_data.get("capture_path"):
        out.write(f"Capture:  {case_data['capture_path']} (sha256:{(case_data.get('capture_sha256') or '')[:16]}...)\n")
    if case_data.get("secondary_capture_path"):
        out.write(f"Baseline: {case_data['secondary_capture_path']}\n")
    decisions: dict[str, Any] = case_data.get("decisions", {})
    analysis = case_data.get("analysis") or {}
    comparison = case_data.get("comparison") or {}
    findings = analysis.get("findings", [])
    diffs = comparison.get("diffs", [])
    out.write(f"Findings: {len(findings)} | Diffs: {len(diffs)} | Notes: {len(case_data.get('notes', []))} | Bookmarks: {len(case_data.get('bookmarks', []))}\n")
    if findings:
        out.write("\nFindings:\n")
        for f in findings:
            fid = f["finding_id"]
            dec = decisions.get(fid, {})
            out.write(
                f"  - [{severity_tag(f['severity'])}] {fid} status={dec.get('status', 'open')} "
                f"hypothesis={dec.get('hypothesis_state', 'pending')} | {f['title']}\n"
            )
    if diffs:
        out.write("\nBehavioural Diffs:\n")
        for d in diffs:
            did = d["diff_id"]
            dec = decisions.get(did, {})
            out.write(
                f"  - [{severity_tag(d['severity'])}] {did} status={dec.get('status', 'open')} "
                f"hypothesis={dec.get('hypothesis_state', 'pending')} | {d['title']}\n"
            )
    notes = case_data.get("notes", [])
    if notes:
        out.write("\nNotes:\n")
        for n in notes:
            out.write(f"  - [{n['created_at']}] ({n['target_type']}:{n['target_id']}) {n['content']}\n")
