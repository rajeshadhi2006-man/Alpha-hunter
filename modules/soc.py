"""SOC and authentication log investigation module."""

from __future__ import annotations

from core.ai_engine import PlannedStep


def plan_soc_investigation(log_path: str) -> list[PlannedStep]:
    """Create structured SOC log analysis steps."""
    return [
        PlannedStep(
            stage="STAGE 3: SOC Log Triage",
            tool_name="internal_log_parser",
            arguments=[log_path],
            target=log_path,
            purpose="Detect failed authentications, brute-force IP clusters, and sudo anomalies.",
            why_suitable="Built-in log parser processes logs deterministically with zero shell risk.",
            expected_outcome="Top attacking IPs and suspicious authentication counts.",
            risk_level="low",
        )
    ]
