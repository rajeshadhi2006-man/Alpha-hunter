"""Evidence-based security report generators (Markdown, JSON, HTML)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from analysis.severity import sort_findings_by_severity


def build_report_payload(session_context: dict[str, Any]) -> dict[str, Any]:
    """Assemble a normalized, evidence-based report payload from session context."""
    session = session_context.get("session", {})
    executions = session_context.get("executions", [])
    findings = sort_findings_by_severity(session_context.get("findings", []))
    prompts = session_context.get("prompts", [])

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}
    classification_counts: dict[str, int] = {}
    for f in findings:
        sev = str(f.get("severity", "INFORMATIONAL")).upper()
        if sev in severity_counts:
            severity_counts[sev] += 1
        cls = str(f.get("classification", "Informational observation"))
        classification_counts[cls] = classification_counts.get(cls, 0) + 1

    tools_used = sorted({ex["tool_name"] for ex in executions if ex.get("approval_status") == "approved"})
    executed_cmds = [
        {
            "tool": ex["tool_name"],
            "command": " ".join(ex.get("command", [])),
            "target": ex.get("target") or "",
            "approval_status": ex.get("approval_status", ""),
            "exit_code": ex.get("exit_code"),
            "timed_out": bool(ex.get("timed_out", False)),
            "duration_ms": ex.get("duration_ms", 0),
            "created_at": ex.get("created_at", ""),
        }
        for ex in executions
    ]

    overall_risk = "INFORMATIONAL"
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if severity_counts[sev] > 0:
            overall_risk = sev
            break

    limitations = [
        "Only explicitly authorized targets and user-approved commands were executed.",
        "Findings reflect the observed target state at the assessment timestamp.",
    ]
    if not tools_used:
        limitations.append("No approved tool executions completed in this session; report contains planning/scope records only.")

    return {
        "session_id": session.get("id"),
        "title": session.get("title", "Security Assessment"),
        "target": session.get("target") or "N/A",
        "scope": session.get("scope", []),
        "assessment_timestamp": datetime.now(timezone.utc).isoformat(),
        "executive_summary": (
            f"ALPHA HUNTER conducted an authorized security assessment for session #{session.get('id')} "
            f"targeting {', '.join(session.get('scope') or [session.get('target') or 'specified scope'])}. "
            f"{len(executed_cmds)} operation(s) were recorded across {len(tools_used)} tool(s), "
            f"yielding {len(findings)} evidence-backed finding(s) (Overall Risk: {overall_risk})."
        ),
        "methodology": [
            "STAGE 1: Target extraction and authorization scope verification",
            "STAGE 2: Reconnaissance and reachable service discovery",
            "STAGE 3: Service identification and configuration triage",
            "STAGE 4: Service-specific inspection",
            "STAGE 5: Evidence-backed vulnerability assessment",
            "STAGE 6: Evidence validation and false-positive filtering",
            "STAGE 7: Severity and risk classification",
            "STAGE 8: Remediation and verification guidance",
            "STAGE 9: Professional report generation",
        ],
        "tools_used": tools_used,
        "commands_executed": executed_cmds,
        "prompts": [p.get("user_prompt", "") for p in prompts],
        "findings": findings,
        "severity_counts": severity_counts,
        "classification_counts": classification_counts,
        "overall_risk": overall_risk,
        "limitations": limitations,
    }


def next_report_base_path(reports_dir: Path, session_id: int) -> Path:
    """Return a clean timestamped path stem inside reports_dir."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    return reports_dir / f"assessment_{session_id:03d}"
