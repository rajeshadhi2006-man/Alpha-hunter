"""Severity classification and CVSS mapping utilities."""

from __future__ import annotations

from typing import Literal

SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
FindingClassification = Literal[
    "Confirmed vulnerability",
    "Potential vulnerability",
    "Unverified suspicion",
    "Informational observation",
]

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFORMATIONAL": 4,
}


def severity_from_cvss(score: float | str | None) -> SeverityLevel:
    """Map a CVSS v3.x base score to a standard severity rating."""
    if score is None or str(score).strip() == "":
        return "INFORMATIONAL"
    try:
        val = float(score)
    except (TypeError, ValueError):
        return "INFORMATIONAL"
    if val >= 9.0:
        return "CRITICAL"
    if val >= 7.0:
        return "HIGH"
    if val >= 4.0:
        return "MEDIUM"
    if val > 0.0:
        return "LOW"
    return "INFORMATIONAL"


def normalize_severity(raw: str | None) -> SeverityLevel:
    """Normalize arbitrary severity labels into canonical ALPHA HUNTER levels."""
    text = (raw or "INFORMATIONAL").strip().upper()
    if text in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}:
        return text  # type: ignore[return-value]
    if text in {"INFO", "NONE"}:
        return "INFORMATIONAL"
    return "INFORMATIONAL"


def sort_findings_by_severity(findings: list[dict]) -> list[dict]:
    """Return findings sorted from highest severity to lowest."""
    return sorted(
        findings,
        key=lambda f: SEVERITY_ORDER.get(str(f.get("severity", "INFORMATIONAL")).upper(), 5),
    )
