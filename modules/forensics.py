"""Digital forensics and PCAP inspection module."""

from __future__ import annotations

from core.ai_engine import PlannedStep


def plan_pcap_analysis(pcap_path: str, available_tools: list[str]) -> list[PlannedStep]:
    """Plan packet capture triage steps using TShark or fallback utilities."""
    if "tshark" in available_tools:
        return [
            PlannedStep(
                stage="STAGE 3: PCAP Protocol Hierarchy",
                tool_name="tshark",
                arguments=["-r", pcap_path, "-q", "-z", "io,phs"],
                target=pcap_path,
                purpose="Summarize protocols observed in packet capture.",
                why_suitable="TShark protocol hierarchy provides an immediate overview of capture traffic.",
                expected_outcome="Protocol counts and byte distribution.",
                risk_level="low",
            )
        ]
    return [
        PlannedStep(
            stage="STAGE 3: Capture Strings Inspection",
            tool_name="strings",
            arguments=["-n", "8", pcap_path],
            target=pcap_path,
            purpose="Extract printable ASCII strings from capture file.",
            why_suitable="Fallback static inspection when TShark is not installed.",
            expected_outcome="Readable hostnames, URIs, and ASCII indicators.",
            risk_level="low",
        )
    ]
