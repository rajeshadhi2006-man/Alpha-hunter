"""Cryptographic certificate and digest inspection module."""

from __future__ import annotations

from core.ai_engine import PlannedStep


def plan_cert_inspection(cert_path: str) -> list[PlannedStep]:
    """Inspect an X.509 certificate file using OpenSSL."""
    return [
        PlannedStep(
            stage="STAGE 3: X.509 Certificate Analysis",
            tool_name="openssl",
            arguments=["x509", "-in", cert_path, "-noout", "-text"],
            target=cert_path,
            purpose="Inspect certificate issuer, validity period, key size, and signature algorithm.",
            why_suitable="OpenSSL directly parses X.509 structure.",
            expected_outcome="Certificate parameters and potential weak crypto indicators.",
            risk_level="low",
        )
    ]
