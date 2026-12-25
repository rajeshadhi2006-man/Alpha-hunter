"""Persistent investigation and conversation memory backed by SQLite."""

from __future__ import annotations

import json
import re
from typing import Any

from database.models import DatabaseManager, utc_now_iso

_SECRET_PATTERNS = [
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"AQ\.[0-9A-Za-z\-_]{16,}"),
    re.compile(r"gsk_[0-9A-Za-z\-_]{16,}"),
    re.compile(r"sk-[A-Za-z0-9\-_]{16,}"),
    re.compile(r"sk-ant-[A-Za-z0-9\-_]{16,}"),
]


def sanitize_text(text: str, extra_secrets: list[str] | None = None) -> str:
    """Redact API keys or credential tokens before persisting logs or history."""
    cleaned = text or ""
    for pat in _SECRET_PATTERNS:
        cleaned = pat.sub("[REDACTED_CREDENTIAL]", cleaned)
    if extra_secrets:
        for secret in extra_secrets:
            if secret and len(secret) >= 6 and secret in cleaned:
                cleaned = cleaned.replace(secret, "[REDACTED_CREDENTIAL]")
    return cleaned


class MemoryManager:
    """Stores and retrieves isolated investigation sessions and history."""

    def __init__(self, db: DatabaseManager, secrets: list[str] | None = None) -> None:
        self.db = db
        self._secrets = secrets or []

    def _clean(self, value: str) -> str:
        return sanitize_text(value, self._secrets)

    def create_session(
        self,
        title: str,
        target: str | None = None,
        scope: list[str] | None = None,
    ) -> int:
        """Create a new investigation session and return its ID."""
        now = utc_now_iso()
        scope_json = json.dumps(scope or [])
        with self.db.connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO sessions (title, target, scope_json, status, created_at, updated_at)
                VALUES (?, ?, ?, 'active', ?, ?)
                """,
                (self._clean(title), target, scope_json, now, now),
            )
            return int(cursor.lastrowid)

    def update_session_scope(self, session_id: int, target: str | None, scope: list[str]) -> None:
        """Update the target and authorized scope for an investigation session."""
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                "UPDATE sessions SET target = COALESCE(?, target), scope_json = ?, updated_at = ? WHERE id = ?",
                (target, json.dumps(scope), now, session_id),
            )

    def update_session_status(self, session_id: int, status: str) -> None:
        """Update session status (active, completed, cancelled)."""
        with self.db.connect() as conn:
            conn.execute(
                "UPDATE sessions SET status = ?, updated_at = ? WHERE id = ?",
                (status, utc_now_iso(), session_id),
            )

    def get_session(self, session_id: int) -> dict[str, Any] | None:
        """Fetch session metadata by ID."""
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
            return self._row_to_session(row) if row else None

    def get_latest_session(self) -> dict[str, Any] | None:
        """Return the most recently updated investigation session."""
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM sessions ORDER BY updated_at DESC, id DESC LIMIT 1"
            ).fetchone()
            return self._row_to_session(row) if row else None

    def list_sessions(self, limit: int = 20) -> list[dict[str, Any]]:
        """List recent investigation sessions with summary counts."""
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT s.*,
                    (SELECT COUNT(*) FROM executions e WHERE e.session_id = s.id) AS exec_count,
                    (SELECT COUNT(*) FROM findings f WHERE f.session_id = s.id) AS finding_count,
                    (SELECT COUNT(*) FROM reports r WHERE r.session_id = s.id) AS report_count
                FROM sessions s
                ORDER BY s.updated_at DESC, s.id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            result = []
            for row in rows:
                item = self._row_to_session(row)
                item["exec_count"] = row["exec_count"]
                item["finding_count"] = row["finding_count"]
                item["report_count"] = row["report_count"]
                result.append(item)
            return result

    def add_prompt(
        self,
        session_id: int,
        user_prompt: str,
        intent: dict[str, Any] | None = None,
        language: str = "english",
    ) -> int:
        """Record a user prompt and its parsed intent."""
        now = utc_now_iso()
        with self.db.connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO prompts (session_id, user_prompt, intent_json, language, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (session_id, self._clean(user_prompt), self._clean(json.dumps(intent or {})), language, now),
            )
            conn.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", (now, session_id))
            return int(cursor.lastrowid)

    def add_plan(
        self,
        session_id: int,
        stage: str,
        plan: dict[str, Any],
        rationale: str = "",
    ) -> int:
        """Record an AI-generated investigation plan."""
        now = utc_now_iso()
        with self.db.connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO plans (session_id, stage, plan_json, rationale, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (session_id, stage, self._clean(json.dumps(plan)), self._clean(rationale), now),
            )
            conn.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", (now, session_id))
            return int(cursor.lastrowid)

    def record_execution(
        self,
        session_id: int,
        tool_name: str,
        command: list[str],
        target: str | None,
        approval_status: str,
        exit_code: int | None = None,
        stdout: str = "",
        stderr: str = "",
        timed_out: bool = False,
        duration_ms: int = 0,
    ) -> int:
        """Store an execution attempt and its captured outputs."""
        now = utc_now_iso()
        with self.db.connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO executions (
                    session_id, tool_name, command_json, target, approval_status,
                    exit_code, stdout, stderr, timed_out, duration_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    tool_name,
                    self._clean(json.dumps(command)),
                    target,
                    approval_status,
                    exit_code,
                    self._clean(stdout),
                    self._clean(stderr),
                    1 if timed_out else 0,
                    duration_ms,
                    now,
                ),
            )
            conn.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", (now, session_id))
            return int(cursor.lastrowid)

    def record_finding(self, session_id: int, finding: dict[str, Any]) -> int:
        """Persist a structured security finding for an investigation session."""
        now = utc_now_iso()
        with self.db.connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO findings (
                    session_id, title, target_host, affected_service, port, evidence,
                    cve, cvss_score, severity, confidence, classification,
                    technical_explanation, potential_impact, attack_surface,
                    false_positive_notes, remediation, verification_steps,
                    source_reference, retrieved_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    self._clean(str(finding.get("title", "Untitled Finding"))),
                    str(finding.get("target_host", "")),
                    str(finding.get("affected_service", "")),
                    str(finding.get("port", "")),
                    self._clean(str(finding.get("evidence", ""))),
                    str(finding.get("cve", "")),
                    str(finding.get("cvss_score", "")),
                    str(finding.get("severity", "INFORMATIONAL")).upper(),
                    str(finding.get("confidence", "Medium")),
                    str(finding.get("classification", "Informational observation")),
                    self._clean(str(finding.get("technical_explanation", ""))),
                    self._clean(str(finding.get("potential_impact", ""))),
                    self._clean(str(finding.get("attack_surface", ""))),
                    self._clean(str(finding.get("false_positive_notes", ""))),
                    self._clean(str(finding.get("remediation", ""))),
                    self._clean(str(finding.get("verification_steps", ""))),
                    str(finding.get("source_reference", "")),
                    str(finding.get("retrieved_at", "")),
                    now,
                ),
            )
            conn.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", (now, session_id))
            return int(cursor.lastrowid)

    def record_report(self, session_id: int, fmt: str, file_path: str) -> int:
        """Record a generated report file path."""
        now = utc_now_iso()
        with self.db.connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO reports (session_id, format, file_path, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (session_id, fmt, file_path, now),
            )
            conn.execute("UPDATE sessions SET updated_at = ? WHERE id = ?", (now, session_id))
            return int(cursor.lastrowid)

    def get_session_context(self, session_id: int) -> dict[str, Any]:
        """Load the full isolated context of a single investigation session."""
        session = self.get_session(session_id)
        if not session:
            return {}
        with self.db.connect() as conn:
            prompts = [dict(r) for r in conn.execute(
                "SELECT * FROM prompts WHERE session_id = ? ORDER BY id ASC", (session_id,)
            ).fetchall()]
            plans = [dict(r) for r in conn.execute(
                "SELECT * FROM plans WHERE session_id = ? ORDER BY id ASC", (session_id,)
            ).fetchall()]
            executions = []
            for r in conn.execute(
                "SELECT * FROM executions WHERE session_id = ? ORDER BY id ASC", (session_id,)
            ).fetchall():
                item = dict(r)
                item["command"] = json.loads(item["command_json"])
                item["timed_out"] = bool(item["timed_out"])
                executions.append(item)
            findings = [dict(r) for r in conn.execute(
                "SELECT * FROM findings WHERE session_id = ? ORDER BY id ASC", (session_id,)
            ).fetchall()]
            reports = [dict(r) for r in conn.execute(
                "SELECT * FROM reports WHERE session_id = ? ORDER BY id ASC", (session_id,)
            ).fetchall()]

        return {
            "session": session,
            "prompts": prompts,
            "plans": plans,
            "executions": executions,
            "findings": findings,
            "reports": reports,
        }

    @staticmethod
    def _row_to_session(row: Any) -> dict[str, Any]:
        data = dict(row)
        data["scope"] = json.loads(data.get("scope_json") or "[]")
        return data
