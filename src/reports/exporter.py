"""Atomic report exporters (JSON, Markdown, and tamper-evident manifest sidecar)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from src import __author__, __ruleset_version__, __version__
from src.reports.manifest import build_manifest
from src.utils.time_utils import format_bytes, format_duration, utc_now_iso


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".npa_tmp_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def render_case_markdown(
    case_payload: dict[str, Any],
    manifest_dict: dict[str, Any],
) -> str:
    """Render an evidence-first Markdown investigation report."""
    lines: list[str] = []
    lines.append(f"# Investigation Report: {case_payload.get('title', 'Untitled Case')}")
    lines.append("")
    lines.append(f"- **Case ID:** `{case_payload.get('case_id', 'n/a')}`")
    lines.append(f"- **Status:** `{case_payload.get('status', 'open')}`")
    lines.append(f"- **Tool / Ruleset:** `npa v{__version__}` / ruleset `v{__ruleset_version__}` (Owner: {__author__})")
    lines.append(f"- **Exported At:** `{utc_now_iso()}`")
    lines.append(f"- **Primary Capture:** `{manifest_dict.get('capture_filename')}` (`sha256:{manifest_dict.get('capture_sha256')}`)")
    if manifest_dict.get("secondary_capture_filename"):
        lines.append(
            f"- **Secondary Capture:** `{manifest_dict.get('secondary_capture_filename')}` "
            f"(`sha256:{manifest_dict.get('secondary_capture_sha256')}`)"
        )
    lines.append(f"- **Manifest Digest:** `sha256:{manifest_dict.get('manifest_digest')}`")
    lines.append("")
    lines.append(f"> {manifest_dict.get('disclaimer')}")
    lines.append("")

    analysis = case_payload.get("analysis") or {}
    comparison = case_payload.get("comparison") or {}
    decisions = case_payload.get("decisions") or {}

    if analysis:
        meta = analysis.get("metadata", {})
        lines.append("## Capture Summary")
        lines.append("")
        lines.append(f"- Backend: `{meta.get('backend_name', 'unknown')}`" + (" (limited fallback)" if meta.get("backend_is_limited") else ""))
        lines.append(f"- IP Packets Analyzed: `{meta.get('ip_packet_count', 0)}` (frames seen: `{meta.get('packet_count', 0)}`, malformed: `{meta.get('malformed_count', 0)}`)")
        lines.append(f"- Duration: `{format_duration(meta.get('duration_seconds'))}`")
        lines.append(f"- Total Wire Bytes: `{format_bytes(int(meta.get('total_wire_bytes', 0)))}`")
        lines.append(f"- Flows Reconstructed: `{len(analysis.get('flows', []))}`")
        lines.append(f"- Endpoints Observed: `{len(analysis.get('endpoints', []))}`")
        lines.append("")

    if comparison:
        lines.append("## Network Behaviour Casebook Comparison")
        lines.append("")
        lines.append(f"- **Compatibility:** {comparison.get('compatibility_summary', 'n/a')}")
        lines.append("")
        lines.append("### Safeguard Checks")
        lines.append("")
        lines.append("| Safeguard | Status | Metric | Detail |")
        lines.append("| --- | --- | --- | --- |")
        for sc in comparison.get("safeguards", []):
            lines.append(
                f"| `{sc.get('name')}` | `{sc.get('status')}` | {sc.get('metric', '')} | {sc.get('detail', '')} |"
            )
        lines.append("")

        diffs = comparison.get("diffs", [])
        lines.append(f"### Behavioural Differences ({len(diffs)})")
        lines.append("")
        if not diffs:
            lines.append("No behavioural differences exceeded the configured thresholds.")
            lines.append("")
        for d in diffs:
            did = d.get("diff_id", "")
            dec = decisions.get(did, {})
            status = dec.get("status", d.get("status", "open"))
            hyp = dec.get("hypothesis_state", d.get("hypothesis_state", "pending"))
            lines.append(f"#### {did} — {d.get('title')}")
            lines.append(
                f"- **Category:** `{d.get('category')}` | **Severity:** `{d.get('severity')}` | "
                f"**Confidence:** `{d.get('confidence')}` | **Status:** `{status}` | **Hypothesis:** `{hyp}`"
            )
            lines.append(f"- **Baseline:** {d.get('baseline_observation')}")
            lines.append(f"- **Investigation:** {d.get('investigation_observation')}")
            lines.append(f"- **Measured Difference:** {d.get('measured_difference')}")
            lines.append(f"- **Time Window:** `{d.get('time_window')}`")
            lines.append(f"- **Related Endpoints:** `{', '.join(d.get('related_endpoints', []))}`")
            lines.append(f"- **Supporting Packets (baseline / incident):** `{d.get('baseline_packet_refs', [])}` / `{d.get('investigation_packet_refs', [])}`")
            lines.append(f"- **OBSERVATION:** {d.get('observation')}")
            lines.append(f"- **INFERENCE:** {d.get('inference')}")
            lines.append(f"- **ALTERNATIVE EXPLANATION:** {d.get('alternative_explanation')}")
            lines.append(f"- **UNKNOWN:** {d.get('unknown')}")
            lines.append("")

    findings = analysis.get("findings", []) if analysis else []
    lines.append(f"## Detection Findings ({len(findings)})")
    lines.append("")
    if not findings:
        lines.append("No rule findings triggered under the selected profile.")
        lines.append("")
    for f in findings:
        fid = f.get("finding_id", "")
        dec = decisions.get(fid, {})
        status = dec.get("status", f.get("status", "open"))
        hyp = dec.get("hypothesis_state", f.get("hypothesis_state", "pending"))
        ev = f.get("evidence", {})
        lines.append(f"### {fid} — {f.get('title')}")
        lines.append(
            f"- **Rule:** `{f.get('rule_id')}` | **Severity:** `{f.get('severity')}` | "
            f"**Confidence:** `{f.get('confidence')}` | **Status:** `{status}` | **Hypothesis:** `{hyp}`"
        )
        lines.append(f"- **Time Window:** `{f.get('time_window')}`")
        lines.append(f"- **Related Endpoints:** `{', '.join(f.get('related_endpoints', []))}`")
        if f.get("manual_labels"):
            lbl_str = ", ".join(f"{k}={v} [manual]" for k, v in f["manual_labels"].items())
            lines.append(f"- **Manual Endpoint Labels:** {lbl_str}")
        lines.append(f"- **Evidence Packet Refs:** `{ev.get('packet_numbers', [])[:20]}`")
        lines.append(f"- **Evidence Flow IDs:** `{ev.get('flow_ids', [])[:15]}`")
        lines.append(f"- **OBSERVATION:** {f.get('observation')}")
        lines.append(f"- **INFERENCE:** {f.get('inference')}")
        lines.append(f"- **ALTERNATIVE EXPLANATION:** {f.get('alternative_explanation')}")
        lines.append(f"- **UNKNOWN:** {f.get('unknown')}")
        lines.append("")

    notes = case_payload.get("notes", [])
    if notes:
        lines.append(f"## Investigator Notes ({len(notes)})")
        lines.append("")
        for n in notes:
            lines.append(
                f"- **[{n.get('created_at')}]** (`{n.get('target_type')}:{n.get('target_id')}`) {n.get('content')}"
            )
        lines.append("")

    bookmarks = case_payload.get("bookmarks", [])
    if bookmarks:
        lines.append(f"## Bookmarked Evidence ({len(bookmarks)})")
        lines.append("")
        for b in bookmarks:
            lines.append(
                f"- `{b.get('target_type')}:{b.get('target_id')}` — {b.get('summary')}"
                + (f" *(note: {b.get('note')})*" if b.get("note") else "")
            )
        lines.append("")

    return "\n".join(lines)


def export_case_bundle(
    case_payload: dict[str, Any],
    output_path: Path | str,
    fmt: str = "markdown",
) -> dict[str, str]:
    """Export an investigation case plus its tamper-evident manifest sidecar."""
    out_path = Path(output_path).expanduser()
    analysis = case_payload.get("analysis") or {}
    comparison = case_payload.get("comparison") or {}
    meta = analysis.get("metadata") or comparison.get("investigation_meta") or {}
    base_meta = comparison.get("baseline_meta") or {}

    capture_filename = meta.get("filename") or Path(str(case_payload.get("capture_path") or "unknown")).name
    capture_sha256 = meta.get("sha256") or case_payload.get("capture_sha256") or ""
    sec_filename = base_meta.get("filename") if base_meta else None
    sec_sha256 = base_meta.get("sha256") if base_meta else None

    config_snapshot = analysis.get("config_snapshot") or {
        "profile_name": case_payload.get("profile_name", "unknown"),
    }
    findings = analysis.get("findings", []) if analysis else []
    diffs = comparison.get("diffs", []) if comparison else []
    notes = case_payload.get("notes", [])
    bookmarks = case_payload.get("bookmarks", [])
    decisions = case_payload.get("decisions", {})

    manifest = build_manifest(
        capture_filename=capture_filename,
        capture_sha256=capture_sha256,
        config_snapshot=config_snapshot,
        findings=findings,
        diffs=diffs,
        notes=notes,
        bookmarks=bookmarks,
        decisions=decisions,
        secondary_capture_filename=sec_filename,
        secondary_capture_sha256=sec_sha256,
        analysis_timestamp=analysis.get("analyzed_at") or comparison.get("created_at"),
    )
    manifest_dict = manifest.to_dict()

    fmt_clean = fmt.strip().lower()
    if fmt_clean in ("md", "markdown"):
        if out_path.suffix == "":
            out_path = out_path.with_suffix(".md")
        content = render_case_markdown(case_payload, manifest_dict)
        _atomic_write_text(out_path, content)
    elif fmt_clean == "json":
        if out_path.suffix == "":
            out_path = out_path.with_suffix(".json")
        payload = dict(case_payload)
        payload["manifest"] = manifest_dict
        _atomic_write_text(out_path, json.dumps(payload, indent=2, default=str))
    else:
        raise ValueError(f"Unsupported export format '{fmt}'. Choose 'markdown' or 'json'.")

    manifest_path = out_path.with_name(f"{out_path.stem}.manifest.json")
    _atomic_write_text(manifest_path, json.dumps(manifest_dict, indent=2, sort_keys=True))

    return {
        "report_path": str(out_path.resolve()),
        "manifest_path": str(manifest_path.resolve()),
        "manifest_digest": manifest.manifest_digest,
        "format": "json" if fmt_clean == "json" else "markdown",
    }
