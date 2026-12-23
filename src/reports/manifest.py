"""Tamper-evident manifest builder and verifier for exported investigations.

NOTE: This produces a cryptographic integrity manifest over exported case artifacts
and original capture SHA-256 hashes. It is NOT a legal chain-of-custody certification.
Original PCAP files are never modified.
"""

from __future__ import annotations

from typing import Any

from src import __author__, __ruleset_version__, __version__
from src.models import EvidenceManifest
from src.utils.hashing import sha256_json
from src.utils.time_utils import utc_now_iso

MANIFEST_VERSION = "1.0"
MANIFEST_DISCLAIMER = (
    "Tamper-evident SHA-256 integrity manifest for technical reproducibility only. "
    "This does NOT constitute legal chain-of-custody certification."
)


def build_manifest(
    capture_filename: str,
    capture_sha256: str,
    config_snapshot: dict[str, Any],
    findings: list[dict[str, Any]],
    diffs: list[dict[str, Any]],
    notes: list[dict[str, Any]],
    bookmarks: list[dict[str, Any]],
    decisions: dict[str, dict[str, str]],
    secondary_capture_filename: str | None = None,
    secondary_capture_sha256: str | None = None,
    analysis_timestamp: str | None = None,
) -> EvidenceManifest:
    """Compute canonical section digests and an overall manifest digest."""
    finding_ids = [str(f.get("finding_id", "")) for f in findings] + [
        str(d.get("diff_id", "")) for d in diffs
    ]

    evidence_refs: dict[str, Any] = {}
    for f in findings:
        fid = str(f.get("finding_id", ""))
        if fid:
            evidence_refs[fid] = f.get("evidence", {})
    for d in diffs:
        did = str(d.get("diff_id", ""))
        if did:
            evidence_refs[did] = {
                "baseline_packet_refs": d.get("baseline_packet_refs", []),
                "investigation_packet_refs": d.get("investigation_packet_refs", []),
                "flow_ids": d.get("flow_ids", []),
                "time_window": d.get("time_window", ""),
            }

    annotations = {
        "notes": notes,
        "bookmarks": bookmarks,
        "decisions": decisions,
    }

    ts = analysis_timestamp or utc_now_iso()
    section_digests = {
        "capture": sha256_json(
            {
                "primary": [capture_filename, capture_sha256],
                "secondary": [secondary_capture_filename, secondary_capture_sha256],
            }
        ),
        "config": sha256_json(config_snapshot),
        "findings_and_diffs": sha256_json(finding_ids),
        "evidence_references": sha256_json(evidence_refs),
        "investigator_annotations": sha256_json(annotations),
    }

    envelope = {
        "manifest_version": MANIFEST_VERSION,
        "tool_version": __version__,
        "ruleset_version": __ruleset_version__,
        "owner": __author__,
        "disclaimer": MANIFEST_DISCLAIMER,
        "capture_filename": capture_filename,
        "capture_sha256": capture_sha256,
        "secondary_capture_filename": secondary_capture_filename,
        "secondary_capture_sha256": secondary_capture_sha256,
        "analysis_timestamp": ts,
        "section_digests": section_digests,
    }
    manifest_digest = sha256_json(envelope)

    return EvidenceManifest(
        manifest_version=MANIFEST_VERSION,
        tool_version=__version__,
        ruleset_version=__ruleset_version__,
        owner=__author__,
        disclaimer=MANIFEST_DISCLAIMER,
        capture_filename=capture_filename,
        capture_sha256=capture_sha256,
        secondary_capture_filename=secondary_capture_filename,
        secondary_capture_sha256=secondary_capture_sha256,
        analysis_timestamp=ts,
        config_snapshot=config_snapshot,
        finding_ids=finding_ids,
        evidence_references=evidence_refs,
        investigator_annotations=annotations,
        section_digests=section_digests,
        manifest_digest=manifest_digest,
    )


def verify_manifest(manifest_dict: dict[str, Any]) -> tuple[bool, list[str]]:
    """Recompute every section digest and the top-level manifest digest."""
    errors: list[str] = []
    expected_sections = manifest_dict.get("section_digests", {})
    if not isinstance(expected_sections, dict):
        return False, ["Missing or invalid section_digests object."]

    recomputed = {
        "capture": sha256_json(
            {
                "primary": [manifest_dict.get("capture_filename"), manifest_dict.get("capture_sha256")],
                "secondary": [
                    manifest_dict.get("secondary_capture_filename"),
                    manifest_dict.get("secondary_capture_sha256"),
                ],
            }
        ),
        "config": sha256_json(manifest_dict.get("config_snapshot", {})),
        "findings_and_diffs": sha256_json(manifest_dict.get("finding_ids", [])),
        "evidence_references": sha256_json(manifest_dict.get("evidence_references", {})),
        "investigator_annotations": sha256_json(manifest_dict.get("investigator_annotations", {})),
    }

    for section, actual_hash in recomputed.items():
        if expected_sections.get(section) != actual_hash:
            errors.append(
                f"Section '{section}' digest mismatch: expected {expected_sections.get(section)}, got {actual_hash}."
            )

    envelope = {
        "manifest_version": manifest_dict.get("manifest_version"),
        "tool_version": manifest_dict.get("tool_version"),
        "ruleset_version": manifest_dict.get("ruleset_version"),
        "owner": manifest_dict.get("owner"),
        "disclaimer": manifest_dict.get("disclaimer"),
        "capture_filename": manifest_dict.get("capture_filename"),
        "capture_sha256": manifest_dict.get("capture_sha256"),
        "secondary_capture_filename": manifest_dict.get("secondary_capture_filename"),
        "secondary_capture_sha256": manifest_dict.get("secondary_capture_sha256"),
        "analysis_timestamp": manifest_dict.get("analysis_timestamp"),
        "section_digests": expected_sections,
    }
    actual_manifest_digest = sha256_json(envelope)
    if manifest_dict.get("manifest_digest") != actual_manifest_digest:
        errors.append(
            f"Top-level manifest_digest mismatch: expected {manifest_dict.get('manifest_digest')}, got {actual_manifest_digest}."
        )

    return len(errors) == 0, errors
