"""Network reconnaissance and service discovery module."""

from __future__ import annotations

from core.ai_engine import PlannedStep


def plan_network_recon(target: str, ports: str | None = None) -> list[PlannedStep]:
    """Generate structured network discovery steps for an authorized target."""
    args = ["-sV", "-T4"]
    if ports:
        args.extend(["-p", ports])
    else:
        args.extend(["--top-ports", "100"])
    args.append(target)
    return [
        PlannedStep(
            stage="STAGE 2: Reconnaissance & Service Identification",
            tool_name="nmap",
            arguments=args,
            target=target,
            purpose="Enumerate open TCP ports and fingerprint service versions.",
            why_suitable="Nmap service detection maps network exposure before deeper checks.",
            expected_outcome="Open ports, service names, and banner versions.",
            risk_level="low",
        )
    ]
