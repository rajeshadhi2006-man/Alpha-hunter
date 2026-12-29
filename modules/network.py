"""Network reconnaissance and service discovery module."""

from __future__ import annotations

from core.ai_engine import PlannedStep


def plan_local_network_info() -> list[PlannedStep]:
    """Inspect connected local network interfaces, subnets, gateways, and sockets."""
    return [
        PlannedStep(
            stage="STAGE 2: Local Connected Network Inspection",
            tool_name="internal_netinfo",
            arguments=["local"],
            target=None,
            purpose="Identify connected network interfaces, local IP/CIDR subnets, default gateway, and listening ports.",
            why_suitable="internal_netinfo inspects local host network state safely without scanning external hosts.",
            expected_outcome="Active interfaces, connected subnets, default gateways, and listening sockets.",
            risk_level="low",
        )
    ]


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
