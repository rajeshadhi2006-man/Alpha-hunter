"""Markdown security assessment report generator."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from reporting import build_report_payload


def generate_markdown_report(session_context: dict[str, Any], output_path: Path) -> Path:
    """Write a comprehensive 13-section Markdown vulnerability assessment report."""
    p = build_report_payload(session_context)
    lines: list[str] = [
        f"# ALPHA HUNTER Security Assessment Report — Session #{p['session_id']}",
        "",
        f"**Title:** {p['title']}  ",
        f"**Assessment Timestamp (UTC):** {p['assessment_timestamp']}  ",
        f"**Overall Risk Rating:** {p['overall_risk']}",
        "",
        "## 1. Executive Summary",
        p["executive_summary"],
        "",
        "## 2. Assessment Scope",
        f"- Primary Target: `{p['target']}`",
        f"- Authorized Scope: {', '.join(f'`{s}`' for s in p['scope']) if p['scope'] else 'None recorded'}",
        "",
        "## 3. Methodology",
        *[f"- {step}" for step in p["methodology"]],
        "",
        "## 4. Tools Used",
        *([f"- `{t}`" for t in p["tools_used"]] or ["- None executed"]),
        "",
        "## 5. Commands Executed",
    ]

    if p["commands_executed"]:
        lines.extend(["| Tool | Target | Approval | Exit | Command |", "|---|---|---|---|---|"])
        for cmd in p["commands_executed"]:
            lines.append(
                f"| `{cmd['tool']}` | `{cmd['target']}` | {cmd['approval_status']} | {cmd['exit_code']} | `{cmd['command']}` |"
            )
    else:
        lines.append("No commands executed.")

    lines.extend(["", "## 6. Findings & 7. Evidence"])
    if p["findings"]:
        for idx, f in enumerate(p["findings"], start=1):
            lines.extend(
                [
                    f"### {idx}. [{f.get('severity')}] {f.get('title')}",
                    f"- **Classification:** {f.get('classification')}",
                    f"- **Target Host:** `{f.get('target_host')}` | **Service:** `{f.get('affected_service')}` | **Port:** `{f.get('port')}`",
                    f"- **Confidence:** {f.get('confidence')} | **CVE:** {f.get('cve') or 'None verified'} | **CVSS:** {f.get('cvss_score') or 'N/A'}",
                    f"- **Technical Explanation:** {f.get('technical_explanation')}",
                    f"- **Potential Impact:** {f.get('potential_impact')}",
                    f"- **Attack Surface:** {f.get('attack_surface')}",
                    f"- **False-Positive Considerations:** {f.get('false_positive_notes')}",
                    f"- **Source / Retrieved:** {f.get('source_reference')} ({f.get('retrieved_at')})",
                    "",
                    "**Evidence:**",
                    "```text",
                    str(f.get("evidence", "")),
                    "```",
                    "",
                ]
            )
    else:
        lines.append("No findings recorded.")

    lines.extend(
        [
            "## 8. Severity Assessment",
            *[f"- **{k}:** {v}" for k, v in p["severity_counts"].items()],
            "",
            "## 9. Risk Analysis",
            f"Highest observed severity is **{p['overall_risk']}**. Findings are differentiated between confirmed vulnerabilities, potential vulnerabilities, and informational observations.",
            "",
            "## 10. Remediation Recommendations",
        ]
    )
    if p["findings"]:
        for idx, f in enumerate(p["findings"], start=1):
            lines.append(f"{idx}. **{f.get('title')}**: {f.get('remediation')}")
    else:
        lines.append("No remediation items required based on current records.")

    lines.extend(["", "## 11. Verification Steps"])
    if p["findings"]:
        for idx, f in enumerate(p["findings"], start=1):
            lines.append(f"{idx}. **{f.get('title')}**: {f.get('verification_steps')}")
    else:
        lines.append("No verification steps pending.")

    lines.extend(
        [
            "",
            "## 12. Limitations",
            *[f"- {lim}" for lim in p["limitations"]],
            "",
            "## 13. Assessment Timestamp",
            f"`{p['assessment_timestamp']}`",
            "",
        ]
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")
    return output_path
