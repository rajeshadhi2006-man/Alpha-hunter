"""HTML security assessment report generator with strict HTML escaping."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any

from reporting import build_report_payload

_SEV_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "MEDIUM": "#d97706",
    "LOW": "#0284c7",
    "INFORMATIONAL": "#475569",
}


def generate_html_report(session_context: dict[str, Any], output_path: Path) -> Path:
    """Render a clean, self-contained HTML security assessment report."""
    p = build_report_payload(session_context)
    esc = html.escape

    cmd_rows = "".join(
        f"<tr><td><code>{esc(c['tool'])}</code></td><td>{esc(c['target'])}</td>"
        f"<td>{esc(c['approval_status'])}</td><td>{esc(str(c['exit_code']))}</td>"
        f"<td><code>{esc(c['command'])}</code></td></tr>"
        for c in p["commands_executed"]
    ) or "<tr><td colspan='5'>No commands executed.</td></tr>"

    finding_cards = ""
    for f in p["findings"]:
        sev = str(f.get("severity", "INFORMATIONAL")).upper()
        color = _SEV_COLORS.get(sev, "#475569")
        finding_cards += f"""
        <div class="finding">
          <div class="finding-header">
            <span class="badge" style="background:{color}">{esc(sev)}</span>
            <strong>{esc(str(f.get('title', '')))}</strong>
            <span class="cls">{esc(str(f.get('classification', '')))}</span>
          </div>
          <p><b>Target:</b> {esc(str(f.get('target_host', '')))} |
             <b>Service:</b> {esc(str(f.get('affected_service', '')))} |
             <b>Port:</b> {esc(str(f.get('port', '')))} |
             <b>CVE:</b> {esc(str(f.get('cve') or 'None verified'))} |
             <b>CVSS:</b> {esc(str(f.get('cvss_score') or 'N/A'))} |
             <b>Confidence:</b> {esc(str(f.get('confidence', '')))}</p>
          <p><b>Technical Explanation:</b> {esc(str(f.get('technical_explanation', '')))}</p>
          <p><b>Potential Impact:</b> {esc(str(f.get('potential_impact', '')))}</p>
          <p><b>Attack Surface:</b> {esc(str(f.get('attack_surface', '')))}</p>
          <p><b>False-Positive Considerations:</b> {esc(str(f.get('false_positive_notes', '')))}</p>
          <pre>{esc(str(f.get('evidence', '')))}</pre>
          <p><b>Remediation:</b> {esc(str(f.get('remediation', '')))}</p>
          <p><b>Verification Steps:</b> {esc(str(f.get('verification_steps', '')))}</p>
          <p class="meta">Source: {esc(str(f.get('source_reference', '')))} | Retrieved: {esc(str(f.get('retrieved_at', '')))}</p>
        </div>
        """
    if not finding_cards:
        finding_cards = "<p>No findings recorded.</p>"

    sev_list = "".join(
        f"<li><b>{esc(k)}:</b> {v}</li>" for k, v in p["severity_counts"].items()
    )
    scope_list = "".join(f"<li><code>{esc(s)}</code></li>" for s in p["scope"]) or "<li>None recorded</li>"
    method_list = "".join(f"<li>{esc(m)}</li>" for m in p["methodology"])
    tools_list = "".join(f"<li><code>{esc(t)}</code></li>" for t in p["tools_used"]) or "<li>None executed</li>"
    lim_list = "".join(f"<li>{esc(l)}</li>" for l in p["limitations"])

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>ALPHA HUNTER Report - Session #{esc(str(p['session_id']))}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.55; }}
    .container {{ max-width: 1050px; margin: 0 auto; }}
    h1, h2 {{ color: #38bdf8; border-bottom: 1px solid #334155; padding-bottom: 6px; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 18px; margin-bottom: 20px; }}
    .finding {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px; margin-bottom: 16px; }}
    .finding-header {{ display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 8px; }}
    .badge {{ color: #fff; font-weight: 700; font-size: 12px; padding: 3px 8px; border-radius: 4px; }}
    .cls {{ color: #94a3b8; font-size: 13px; margin-left: auto; }}
    pre {{ background: #020617; color: #a7f3d0; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 13px; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ border: 1px solid #334155; padding: 8px 10px; text-align: left; font-size: 13px; }}
    th {{ background: #0f172a; color: #38bdf8; }}
    code {{ color: #7dd3fc; }}
    .meta {{ color: #94a3b8; font-size: 12px; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>ALPHA HUNTER — Security Assessment Report</h1>
    <div class="card">
      <p><b>Session ID:</b> #{esc(str(p['session_id']))} | <b>Title:</b> {esc(str(p['title']))}</p>
      <p><b>Overall Risk:</b> {esc(str(p['overall_risk']))} | <b>Timestamp (UTC):</b> {esc(str(p['assessment_timestamp']))}</p>
    </div>

    <h2>1. Executive Summary</h2>
    <div class="card"><p>{esc(p['executive_summary'])}</p></div>

    <h2>2. Assessment Scope</h2>
    <div class="card"><ul>{scope_list}</ul></div>

    <h2>3. Methodology</h2>
    <div class="card"><ol>{method_list}</ol></div>

    <h2>4. Tools Used</h2>
    <div class="card"><ul>{tools_list}</ul></div>

    <h2>5. Commands Executed</h2>
    <div class="card">
      <table>
        <thead><tr><th>Tool</th><th>Target</th><th>Approval</th><th>Exit</th><th>Command</th></tr></thead>
        <tbody>{cmd_rows}</tbody>
      </table>
    </div>

    <h2>6. Findings &amp; 7. Evidence</h2>
    {finding_cards}

    <h2>8. Severity Assessment &amp; 9. Risk Analysis</h2>
    <div class="card"><ul>{sev_list}</ul><p>Overall Assessment Risk: <b>{esc(str(p['overall_risk']))}</b></p></div>

    <h2>10. Remediation Recommendations &amp; 11. Verification Steps</h2>
    <div class="card"><p>Detailed remediation and verification procedures are attached to each finding above.</p></div>

    <h2>12. Limitations &amp; 13. Timestamp</h2>
    <div class="card"><ul>{lim_list}</ul><p class="meta">Generated at {esc(str(p['assessment_timestamp']))}</p></div>
  </div>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(doc, encoding="utf-8")
    return output_path
