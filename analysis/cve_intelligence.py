"""CVE intelligence lookup and verification against NVD API 2.0."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@dataclass
class CVERecord:
    """Verified CVE record retrieved from NVD."""

    cve_id: str
    description: str
    cvss_score: str
    severity: str
    source_reference: str
    retrieved_at: str
    verified: bool = True


class CVEIntelligenceClient:
    """Queries official NVD CVE records with validation and source attribution."""

    def __init__(self, timeout: float = 8.0) -> None:
        self.timeout = timeout
        self._cache: dict[str, CVERecord] = {}

    @staticmethod
    def is_valid_cve_id(cve_id: str) -> bool:
        """Validate CVE identifier syntax."""
        return bool(_CVE_RE.match((cve_id or "").strip()))

    def lookup_cve(self, cve_id: str) -> CVERecord | None:
        """Fetch verified CVE details from NVD; returns None if invalid or unavailable."""
        cleaned = (cve_id or "").strip().upper()
        if not self.is_valid_cve_id(cleaned):
            return None
        if cleaned in self._cache:
            return self._cache[cleaned]

        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.get(
                    NVD_API_URL,
                    params={"cveId": cleaned},
                    headers={"User-Agent": "ALPHA-HUNTER/0.1 (Authorized Security CLI)"},
                )
            if resp.status_code != 200:
                return None
            data = resp.json()
            vulns = data.get("vulnerabilities", [])
            if not vulns:
                return None
            cve_obj = vulns[0].get("cve", {})
            descriptions = cve_obj.get("descriptions", [])
            desc = next(
                (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
                descriptions[0].get("value", "") if descriptions else "",
            )
            cvss_score, severity = self._extract_cvss(cve_obj.get("metrics", {}))
            record = CVERecord(
                cve_id=cleaned,
                description=desc,
                cvss_score=cvss_score,
                severity=severity,
                source_reference=f"https://nvd.nist.gov/vuln/detail/{cleaned}",
                retrieved_at=datetime.now(timezone.utc).isoformat(),
                verified=True,
            )
            self._cache[cleaned] = record
            return record
        except Exception:
            return None

    @staticmethod
    def _extract_cvss(metrics: dict) -> tuple[str, str]:
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            items = metrics.get(key)
            if isinstance(items, list) and items:
                cvss_data = items[0].get("cvssData", {})
                score = cvss_data.get("baseScore")
                sev = cvss_data.get("baseSeverity") or items[0].get("baseSeverity") or ""
                return (str(score) if score is not None else "", str(sev).upper())
        return "", ""
