"""Steganography and image metadata analysis module."""

from __future__ import annotations

from core.ai_engine import PlannedStep


def plan_stego_inspection(image_path: str, available_tools: list[str]) -> list[PlannedStep]:
    """Inspect image metadata and embedded signatures."""
    steps: list[PlannedStep] = []
    if "exiftool" in available_tools:
        steps.append(
            PlannedStep(
                stage="STAGE 3: Metadata Inspection",
                tool_name="exiftool",
                arguments=[image_path],
                target=image_path,
                purpose="Extract EXIF, XMP, comment, and warning metadata tags.",
                why_suitable="ExifTool reveals embedded metadata comments safely.",
                expected_outcome="Structured tag list.",
                risk_level="low",
            )
        )
    if "binwalk" in available_tools:
        steps.append(
            PlannedStep(
                stage="STAGE 4: Embedded Signature Scan",
                tool_name="binwalk",
                arguments=[image_path],
                target=image_path,
                purpose="Detect concatenated or embedded archives inside image bytes.",
                why_suitable="Binwalk scans magic headers for appended payloads.",
                expected_outcome="Offset list of embedded file signatures.",
                risk_level="low",
            )
        )
    return steps
