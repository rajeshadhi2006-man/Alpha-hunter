"""Nuclei template-based vulnerability scanner adapter."""

from __future__ import annotations

import json
from typing import Any

from tools.base import ToolAdapter


class NucleiAdapter(ToolAdapter):
    """Adapter for Nuclei vulnerability verification."""

    name = "nuclei"
    category = "vulnerability"
    description = "Template-based vulnerability and misconfiguration verification"
    kali_package = "nuclei"

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        matches: list[dict[str, Any]] = []
        for line in (stdout or "").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("{"):
                try:
                    item = json.loads(stripped)
                    info = item.get("info", {})
                    matches.append(
                        {
                            "template_id": item.get("template-id", ""),
                            "name": info.get("name", item.get("template-id", "Nuclei Match")),
                            "severity": str(info.get("severity", "info")).upper(),
                            "matched_at": item.get("matched-at", ""),
                            "description": info.get("description", ""),
                            "reference": info.get("reference", []),
                        }
                    )
                    continue
                except json.JSONDecodeError:
                    pass
            matches.append({"raw": stripped})
        return {"tool": self.name, "matches": matches, "raw_stderr": stderr.strip()}
