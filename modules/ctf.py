"""Authorized CTF & defensive challenge workflow helper."""

from __future__ import annotations

from core.ai_engine import PlannedStep


def plan_ctf_triage(artifact_path: str, available_tools: list[str]) -> list[PlannedStep]:
    """Select static triage steps for an authorized CTF artifact."""
    steps: list[PlannedStep] = []
    if "file" in available_tools:
        steps.append(
            PlannedStep(
                stage="STAGE 2: Artifact Identification",
                tool_name="file",
                arguments=[artifact_path],
                target=artifact_path,
                purpose="Identify challenge file format.",
                why_suitable="Determining file type prevents running mismatched tools.",
                expected_outcome="File type classification.",
                risk_level="low",
            )
        )
    if "strings" in available_tools:
        steps.append(
            PlannedStep(
                stage="STAGE 3: Readable Strings Extraction",
                tool_name="strings",
                arguments=["-n", "6", artifact_path],
                target=artifact_path,
                purpose="Extract ASCII strings for static artifact triage.",
                why_suitable="Non-destructive static string inspection.",
                expected_outcome="Printable strings list.",
                risk_level="low",
            )
        )
    return steps
