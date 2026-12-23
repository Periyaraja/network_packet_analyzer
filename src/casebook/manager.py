"""High-level investigation casebook manager bridging analysis, comparison, and SQLite."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.analysis.behaviour_compare import compare_pcaps
from src.analysis.pipeline import analyze_pcap
from src.config.profiles import AnalysisProfile, resolve_profile
from src.models import AnalysisResult, BehaviourComparisonResult
from src.reports.exporter import export_case_bundle
from src.storage.workspace_db import WorkspaceDB


class CasebookManager:
    """Orchestrates persistent investigations for both CLI and TUI."""

    def __init__(self, db: WorkspaceDB | None = None) -> None:
        self.db = db if db is not None else WorkspaceDB()

    def _get_profile(self, name: str | None) -> AnalysisProfile:
        profiles = self.db.list_profiles()
        target = name or self.db.get_preferences().active_profile
        return resolve_profile(target, custom_profiles=profiles)

    def open_analysis_case(
        self,
        pcap_path: Path | str,
        title: str | None = None,
        description: str = "",
        profile_name: str | None = None,
        backend_pref: str = "auto",
        display_filter: str | None = None,
        max_packets: int | None = None,
        save_case: bool = True,
    ) -> tuple[str | None, AnalysisResult]:
        profile = self._get_profile(profile_name)
        labels = self.db.get_endpoint_labels()
        result = analyze_pcap(
            pcap_path=pcap_path,
            profile=profile,
            backend_pref=backend_pref,
            display_filter=display_filter,
            max_packets=max_packets,
            manual_labels=labels,
        )
        self.db.record_recent_pcap(
            path=result.metadata.path,
            sha256=result.metadata.sha256,
            size_bytes=result.metadata.size_bytes,
            packet_count=result.metadata.ip_packet_count,
        )
        case_id: str | None = None
        if save_case:
            case_id = self.db.create_case(
                title=title or f"Analysis: {result.metadata.filename}",
                description=description,
                capture_path=result.metadata.path,
                capture_sha256=result.metadata.sha256,
                profile_name=profile.name,
                analysis_data=result.to_dict(),
            )
        return case_id, result

    def open_comparison_case(
        self,
        baseline_path: Path | str,
        incident_path: Path | str,
        title: str | None = None,
        description: str = "",
        profile_name: str | None = None,
        backend_pref: str = "auto",
        display_filter: str | None = None,
        max_packets: int | None = None,
        save_case: bool = True,
    ) -> tuple[str | None, BehaviourComparisonResult, AnalysisResult, AnalysisResult]:
        profile = self._get_profile(profile_name)
        labels = self.db.get_endpoint_labels()
        comp, base_res, inv_res = compare_pcaps(
            baseline_path=baseline_path,
            investigation_path=incident_path,
            profile=profile,
            backend_pref=backend_pref,
            display_filter=display_filter,
            max_packets=max_packets,
            manual_labels=labels,
        )
        for res in (base_res, inv_res):
            self.db.record_recent_pcap(
                path=res.metadata.path,
                sha256=res.metadata.sha256,
                size_bytes=res.metadata.size_bytes,
                packet_count=res.metadata.ip_packet_count,
            )
        case_id: str | None = None
        if save_case:
            case_id = self.db.create_case(
                title=title or f"Compare: {base_res.metadata.filename} vs {inv_res.metadata.filename}",
                description=description,
                capture_path=inv_res.metadata.path,
                capture_sha256=inv_res.metadata.sha256,
                secondary_capture_path=base_res.metadata.path,
                secondary_capture_sha256=base_res.metadata.sha256,
                profile_name=profile.name,
                analysis_data=inv_res.to_dict(),
                comparison_data=comp.to_dict(),
            )
        return case_id, comp, base_res, inv_res

    def load_case_full(self, case_id: str) -> dict[str, Any]:
        case = self.db.get_case(case_id)
        if case is None:
            raise KeyError(f"Case '{case_id}' not found.")
        case["notes"] = self.db.list_notes(case_id=case_id)
        case["bookmarks"] = self.db.list_bookmarks(case_id=case_id)
        case["decisions"] = self.db.get_finding_decisions(case_id)
        return case

    def add_note(
        self,
        case_id: str | None,
        content: str,
        target_type: str = "case",
        target_id: str = "",
    ) -> dict[str, Any]:
        if case_id is not None and self.db.get_case(case_id) is None:
            raise KeyError(f"Case '{case_id}' not found.")
        return self.db.add_note(
            content=content,
            case_id=case_id,
            target_type=target_type,
            target_id=target_id,
        )

    def set_hypothesis(self, case_id: str, item_id: str, state: str) -> dict[str, Any]:
        if self.db.get_case(case_id) is None:
            raise KeyError(f"Case '{case_id}' not found.")
        return self.db.set_finding_decision(case_id, item_id, hypothesis_state=state)

    def set_finding_status(self, case_id: str, item_id: str, status: str) -> dict[str, Any]:
        if self.db.get_case(case_id) is None:
            raise KeyError(f"Case '{case_id}' not found.")
        return self.db.set_finding_decision(case_id, item_id, status=status)

    def export_case(
        self,
        case_id: str,
        output_path: Path | str | None = None,
        fmt: str = "markdown",
    ) -> dict[str, str]:
        payload = self.load_case_full(case_id)
        if output_path is None:
            ext = ".json" if fmt.strip().lower() == "json" else ".md"
            reports_dir = self.db.db_path.parent / "reports"
            reports_dir.mkdir(parents=True, exist_ok=True)
            output_path = reports_dir / f"{case_id}{ext}"
        exported = export_case_bundle(payload, output_path=output_path, fmt=fmt)
        self.db.record_report(
            format_name=exported["format"],
            output_path=exported["report_path"],
            case_id=case_id,
            manifest_path=exported["manifest_path"],
            manifest_digest=exported["manifest_digest"],
        )
        return exported

    def inspect_evidence(self, case_id: str, item_id: str) -> dict[str, Any]:
        payload = self.load_case_full(case_id)
        analysis = payload.get("analysis") or {}
        comparison = payload.get("comparison") or {}
        for f in analysis.get("findings", []):
            if f.get("finding_id") == item_id:
                return {"kind": "finding", "item": f, "decision": payload["decisions"].get(item_id)}
        for d in comparison.get("diffs", []):
            if d.get("diff_id") == item_id:
                return {"kind": "diff", "item": d, "decision": payload["decisions"].get(item_id)}
        for fl in analysis.get("flows", []):
            if fl.get("flow_id") == item_id:
                return {"kind": "flow", "item": fl}
        raise KeyError(f"Evidence item '{item_id}' not found in case '{case_id}'.")
