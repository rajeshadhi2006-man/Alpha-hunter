"""Gobuster content discovery adapter."""

from __future__ import annotations

import re
from typing import Any

from tools.base import ToolAdapter

_GOBUSTER_RE = re.compile(r"^(/\S+)\s+\(Status:\s*(\d+)\)", re.IGNORECASE)


class GobusterAdapter(ToolAdapter):
    """Adapter for Gobuster authorized web path discovery."""

    name = "gobuster"
    category = "web"
    description = "Authorized directory and endpoint enumeration"
    kali_package = "gobuster"

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        paths: list[dict[str, str]] = []
        for line in (stdout or "").splitlines():
            m = _GOBUSTER_RE.match(line.strip())
            if m:
                paths.append({"path": m.group(1), "status": m.group(2)})
        return {"tool": self.name, "discovered_paths": paths, "raw_stderr": stderr.strip()}
