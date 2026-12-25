"""Static binary and reverse engineering triage module."""

from __future__ import annotations

from core.ai_engine import PlannedStep


def plan_elf_analysis(binary_path: str, available_tools: list[str]) -> list[PlannedStep]:
    """Plan safe static inspection of an ELF binary."""
    steps: list[PlannedStep] = []
    if "file" in available_tools:
        steps.append(
            PlannedStep(
                stage="STAGE 3: Binary Identification",
                tool_name="file",
                arguments=[binary_path],
                target=binary_path,
                purpose="Determine architecture, linkage, and stripping status.",
                why_suitable="`file` identifies ELF class and format quickly.",
                expected_outcome="Binary format summary.",
                risk_level="low",
            )
        )
    if "readelf" in available_tools:
        steps.append(
            PlannedStep(
                stage="STAGE 4: ELF Header & Security Feature Check",
                tool_name="readelf",
                arguments=["-h", "-l", binary_path],
                target=binary_path,
                purpose="Inspect ELF headers and program segments (NX/PIE indicators).",
                why_suitable="Readelf parses ELF structure statically without executing the binary.",
                expected_outcome="Header and segment security attributes.",
                risk_level="low",
            )
        )
    return steps
