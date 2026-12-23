"""Local SQLite persistence for the personal security investigation workbench.

Stores cases, notes, hypothesis decisions, bookmarks, manual endpoint labels,
recent PCAPs, saved baselines, profiles, display filters, favourite commands,
generated reports, saved layouts, and preferences strictly on disk.
Never transmits data externally.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from src.config.paths import get_workspace_db_path
from src.config.profiles import AnalysisProfile, get_builtin_profiles
from src.config.settings import WorkbenchPreferences, WorkspaceLayout
from src.utils.time_utils import utc_now_iso

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    capture_path TEXT,
    capture_sha256 TEXT,
    secondary_capture_path TEXT,
    secondary_capture_sha256 TEXT,
    profile_name TEXT NOT NULL DEFAULT 'baseline-comparison',
    analysis_json TEXT,
    comparison_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_decisions (
    case_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    hypothesis_state TEXT NOT NULL DEFAULT 'pending',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (case_id, item_id),
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS notes (
    note_id TEXT PRIMARY KEY,
    case_id TEXT,
    target_type TEXT NOT NULL DEFAULT 'case',
    target_id TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS bookmarks (
    bookmark_id TEXT PRIMARY KEY,
    case_id TEXT,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    summary TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS endpoint_labels (
    ip TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'host',
    notes TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recent_pcaps (
    path TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL DEFAULT '',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    packet_count INTEGER NOT NULL DEFAULT 0,
    last_opened TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS saved_baselines (
    name TEXT PRIMARY KEY,
    pcap_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS saved_filters (
    name TEXT PRIMARY KEY,
    expression TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'all',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS favourite_commands (
    name TEXT PRIMARY KEY,
    command TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS profiles (
    name TEXT PRIMARY KEY,
    profile_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS layouts (
    name TEXT PRIMARY KEY,
    layout_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    case_id TEXT,
    format TEXT NOT NULL,
    output_path TEXT NOT NULL,
    manifest_path TEXT NOT NULL DEFAULT '',
    manifest_digest TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS preferences (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


class WorkspaceDB:
    """Thread-safe-per-call SQLite repository for local investigation state."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else get_workspace_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)
            # Ensure a default layout row exists without overwriting customizations
            existing = conn.execute("SELECT name FROM layouts WHERE name = 'default'").fetchone()
            if existing is None:
                now = utc_now_iso()
                conn.execute(
                    "INSERT INTO layouts (name, layout_json, updated_at) VALUES (?, ?, ?)",
                    ("default", json.dumps(WorkspaceLayout().to_dict()), now),
                )

    # --- Cases ---

    def create_case(
        self,
        title: str,
        description: str = "",
        capture_path: str | None = None,
        capture_sha256: str | None = None,
        secondary_capture_path: str | None = None,
        secondary_capture_sha256: str | None = None,
        profile_name: str = "baseline-comparison",
        analysis_data: dict[str, Any] | None = None,
        comparison_data: dict[str, Any] | None = None,
        case_id: str | None = None,
    ) -> str:
        cid = case_id or f"CASE-{uuid.uuid4().hex[:8].upper()}"
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cases (
                    case_id, title, description, status,
                    capture_path, capture_sha256,
                    secondary_capture_path, secondary_capture_sha256,
                    profile_name, analysis_json, comparison_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid,
                    title,
                    description,
                    capture_path,
                    capture_sha256,
                    secondary_capture_path,
                    secondary_capture_sha256,
                    profile_name,
                    json.dumps(analysis_data) if analysis_data is not None else None,
                    json.dumps(comparison_data) if comparison_data is not None else None,
                    now,
                    now,
                ),
            )
        return cid

    def update_case_artifacts(
        self,
        case_id: str,
        analysis_data: dict[str, Any] | None = None,
        comparison_data: dict[str, Any] | None = None,
        capture_path: str | None = None,
        capture_sha256: str | None = None,
        secondary_capture_path: str | None = None,
        secondary_capture_sha256: str | None = None,
        status: str | None = None,
    ) -> None:
        fields: list[str] = ["updated_at = ?"]
        params: list[Any] = [utc_now_iso()]
        if analysis_data is not None:
            fields.append("analysis_json = ?")
            params.append(json.dumps(analysis_data))
        if comparison_data is not None:
            fields.append("comparison_json = ?")
            params.append(json.dumps(comparison_data))
        if capture_path is not None:
            fields.append("capture_path = ?")
            params.append(capture_path)
        if capture_sha256 is not None:
            fields.append("capture_sha256 = ?")
            params.append(capture_sha256)
        if secondary_capture_path is not None:
            fields.append("secondary_capture_path = ?")
            params.append(secondary_capture_path)
        if secondary_capture_sha256 is not None:
            fields.append("secondary_capture_sha256 = ?")
            params.append(secondary_capture_sha256)
        if status is not None:
            fields.append("status = ?")
            params.append(status)
        params.append(case_id)
        with self._connect() as conn:
            conn.execute(f"UPDATE cases SET {', '.join(fields)} WHERE case_id = ?", params)

    def get_case(self, case_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["analysis"] = json.loads(data["analysis_json"]) if data.get("analysis_json") else None
        data["comparison"] = (
            json.loads(data["comparison_json"]) if data.get("comparison_json") else None
        )
        data.pop("analysis_json", None)
        data.pop("comparison_json", None)
        return data

    def list_cases(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT case_id, title, description, status, capture_path, capture_sha256,
                       secondary_capture_path, profile_name, created_at, updated_at
                FROM cases ORDER BY updated_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Finding / diff decisions ---

    def set_finding_decision(
        self,
        case_id: str,
        item_id: str,
        status: str | None = None,
        hypothesis_state: str | None = None,
    ) -> dict[str, Any]:
        valid_status = {"open", "benign", "unresolved"}
        valid_hyp = {"pending", "accepted", "rejected"}
        if status is not None and status not in valid_status:
            raise ValueError(f"Invalid status '{status}'. Expected one of {sorted(valid_status)}.")
        if hypothesis_state is not None and hypothesis_state not in valid_hyp:
            raise ValueError(
                f"Invalid hypothesis_state '{hypothesis_state}'. Expected one of {sorted(valid_hyp)}."
            )
        now = utc_now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                "SELECT status, hypothesis_state FROM finding_decisions WHERE case_id = ? AND item_id = ?",
                (case_id, item_id),
            ).fetchone()
            new_status = status if status is not None else (cur["status"] if cur else "open")
            new_hyp = (
                hypothesis_state
                if hypothesis_state is not None
                else (cur["hypothesis_state"] if cur else "pending")
            )
            conn.execute(
                """
                INSERT INTO finding_decisions (case_id, item_id, status, hypothesis_state, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(case_id, item_id) DO UPDATE SET
                    status = excluded.status,
                    hypothesis_state = excluded.hypothesis_state,
                    updated_at = excluded.updated_at
                """,
                (case_id, item_id, new_status, new_hyp, now),
            )
            conn.execute("UPDATE cases SET updated_at = ? WHERE case_id = ?", (now, case_id))
        return {
            "case_id": case_id,
            "item_id": item_id,
            "status": new_status,
            "hypothesis_state": new_hyp,
            "updated_at": now,
        }

    def get_finding_decisions(self, case_id: str) -> dict[str, dict[str, str]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT item_id, status, hypothesis_state, updated_at FROM finding_decisions WHERE case_id = ?",
                (case_id,),
            ).fetchall()
        return {r["item_id"]: dict(r) for r in rows}

    # --- Notes ---

    def add_note(
        self,
        content: str,
        case_id: str | None = None,
        target_type: str = "case",
        target_id: str = "",
    ) -> dict[str, Any]:
        cleaned = content.strip()
        if not cleaned:
            raise ValueError("Note content cannot be empty.")
        note_id = f"NOTE-{uuid.uuid4().hex[:8].upper()}"
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO notes (note_id, case_id, target_type, target_id, content, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (note_id, case_id, target_type, target_id, cleaned, now, now),
            )
            if case_id:
                conn.execute("UPDATE cases SET updated_at = ? WHERE case_id = ?", (now, case_id))
        return {
            "note_id": note_id,
            "case_id": case_id,
            "target_type": target_type,
            "target_id": target_id,
            "content": cleaned,
            "created_at": now,
            "updated_at": now,
        }

    def list_notes(self, case_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if case_id is not None:
                rows = conn.execute(
                    "SELECT * FROM notes WHERE case_id = ? ORDER BY created_at DESC LIMIT ?",
                    (case_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM notes ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    # --- Bookmarks ---

    def add_bookmark(
        self,
        target_type: str,
        target_id: str,
        summary: str,
        note: str = "",
        case_id: str | None = None,
    ) -> dict[str, Any]:
        valid_types = {"packet", "flow", "endpoint", "dns", "finding", "timeline", "diff"}
        if target_type not in valid_types:
            raise ValueError(f"Unsupported bookmark target_type '{target_type}'.")
        bookmark_id = f"BMK-{uuid.uuid4().hex[:8].upper()}"
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO bookmarks (bookmark_id, case_id, target_type, target_id, summary, note, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (bookmark_id, case_id, target_type, target_id, summary, note.strip(), now),
            )
        return {
            "bookmark_id": bookmark_id,
            "case_id": case_id,
            "target_type": target_type,
            "target_id": target_id,
            "summary": summary,
            "note": note.strip(),
            "created_at": now,
        }

    def list_bookmarks(
        self,
        case_id: str | None = None,
        target_type: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if case_id is not None:
            clauses.append("case_id = ?")
            params.append(case_id)
        if target_type is not None:
            clauses.append("target_type = ?")
            params.append(target_type)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM bookmarks {where} ORDER BY created_at DESC",
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def delete_bookmark(self, bookmark_id: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM bookmarks WHERE bookmark_id = ?", (bookmark_id,))

    # --- Endpoint notebook (manual labels) ---

    def set_endpoint_label(
        self,
        ip: str,
        label: str,
        category: str = "host",
        notes: str = "",
    ) -> dict[str, Any]:
        ip_clean = ip.strip()
        label_clean = label.strip()
        if not ip_clean or not label_clean:
            raise ValueError("Both IP address and label are required.")
        now = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO endpoint_labels (ip, label, category, notes, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    label = excluded.label,
                    category = excluded.category,
                    notes = excluded.notes,
                    updated_at = excluded.updated_at
                """,
                (ip_clean, label_clean, category.strip() or "host", notes.strip(), now),
            )
        return {
            "ip": ip_clean,
            "label": label_clean,
            "category": category.strip() or "host",
            "notes": notes.strip(),
            "updated_at": now,
        }

    def get_endpoint_labels(self) -> dict[str, dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM endpoint_labels ORDER BY ip").fetchall()
        return {r["ip"]: dict(r) for r in rows}

    def delete_endpoint_label(self, ip: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM endpoint_labels WHERE ip = ?", (ip.strip(),))

    # --- Recent PCAPs ---

    def record_recent_pcap(
        self,
        path: str,
        sha256: str = "",
        size_bytes: int = 0,
        packet_count: int = 0,
    ) -> None:
        p = str(Path(path).resolve())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO recent_pcaps (path, filename, sha256, size_bytes, packet_count, last_opened)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(path) DO UPDATE SET
                    filename = excluded.filename,
                    sha256 = CASE WHEN excluded.sha256 != '' THEN excluded.sha256 ELSE recent_pcaps.sha256 END,
                    size_bytes = CASE WHEN excluded.size_bytes > 0 THEN excluded.size_bytes ELSE recent_pcaps.size_bytes END,
                    packet_count = CASE WHEN excluded.packet_count > 0 THEN excluded.packet_count ELSE recent_pcaps.packet_count END,
                    last_opened = excluded.last_opened
                """,
                (p, Path(p).name, sha256, size_bytes, packet_count, utc_now_iso()),
            )

    def list_recent_pcaps(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM recent_pcaps ORDER BY last_opened DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Saved baselines ---

    def save_baseline(self, name: str, pcap_path: str, sha256: str, notes: str = "") -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO saved_baselines (name, pcap_path, sha256, notes, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    pcap_path = excluded.pcap_path,
                    sha256 = excluded.sha256,
                    notes = excluded.notes,
                    created_at = excluded.created_at
                """,
                (name.strip(), str(Path(pcap_path).resolve()), sha256, notes.strip(), utc_now_iso()),
            )

    def list_baselines(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM saved_baselines ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]

    def get_latest_baseline(self) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM saved_baselines ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
        return dict(row) if row else None

    # --- Saved filters & favourite commands ---

    def save_filter(self, name: str, expression: str, scope: str = "all") -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO saved_filters (name, expression, scope, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    expression = excluded.expression,
                    scope = excluded.scope
                """,
                (name.strip(), expression.strip(), scope.strip() or "all", utc_now_iso()),
            )

    def list_saved_filters(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM saved_filters ORDER BY name").fetchall()
        return [dict(r) for r in rows]

    def save_favourite_command(self, name: str, command: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO favourite_commands (name, command, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET command = excluded.command
                """,
                (name.strip(), command.strip(), utc_now_iso()),
            )

    def list_favourite_commands(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM favourite_commands ORDER BY name").fetchall()
        return [dict(r) for r in rows]

    # --- Profiles ---

    def save_profile(self, profile: AnalysisProfile) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO profiles (name, profile_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    profile_json = excluded.profile_json,
                    updated_at = excluded.updated_at
                """,
                (profile.name, json.dumps(profile.to_dict()), utc_now_iso()),
            )

    def list_profiles(self) -> dict[str, AnalysisProfile]:
        merged = get_builtin_profiles()
        with self._connect() as conn:
            rows = conn.execute("SELECT name, profile_json FROM profiles").fetchall()
        for r in rows:
            try:
                merged[r["name"]] = AnalysisProfile.from_dict(json.loads(r["profile_json"]))
            except Exception:
                continue
        return merged

    # --- Layouts ---

    def save_layout(self, layout: WorkspaceLayout) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO layouts (name, layout_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    layout_json = excluded.layout_json,
                    updated_at = excluded.updated_at
                """,
                (layout.name, json.dumps(layout.to_dict()), utc_now_iso()),
            )

    def list_layouts(self) -> dict[str, WorkspaceLayout]:
        out: dict[str, WorkspaceLayout] = {}
        with self._connect() as conn:
            rows = conn.execute("SELECT name, layout_json FROM layouts ORDER BY name").fetchall()
        for r in rows:
            try:
                out[r["name"]] = WorkspaceLayout.from_dict(json.loads(r["layout_json"]))
            except Exception:
                continue
        if "default" not in out:
            out["default"] = WorkspaceLayout()
        return out

    # --- Reports ---

    def record_report(
        self,
        format_name: str,
        output_path: str,
        case_id: str | None = None,
        manifest_path: str = "",
        manifest_digest: str = "",
    ) -> str:
        rid = f"RPT-{uuid.uuid4().hex[:8].upper()}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO reports (report_id, case_id, format, output_path, manifest_path, manifest_digest, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (rid, case_id, format_name, output_path, manifest_path, manifest_digest, utc_now_iso()),
            )
        return rid

    def list_reports(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM reports ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Preferences ---

    def get_preferences(self) -> WorkbenchPreferences:
        with self._connect() as conn:
            row = conn.execute("SELECT value_json FROM preferences WHERE key = 'workbench'").fetchone()
        if row is None:
            return WorkbenchPreferences()
        try:
            return WorkbenchPreferences.from_dict(json.loads(row["value_json"]))
        except Exception:
            return WorkbenchPreferences()

    def save_preferences(self, prefs: WorkbenchPreferences) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO preferences (key, value_json, updated_at)
                VALUES ('workbench', ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_at = excluded.updated_at
                """,
                (json.dumps(prefs.to_dict()), utc_now_iso()),
            )
