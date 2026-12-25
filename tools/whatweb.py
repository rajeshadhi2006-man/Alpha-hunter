"""WhatWeb web technology fingerprinting adapter."""

from __future__ import annotations

import re
from typing import Any

from tools.base import ToolAdapter

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


class WhatWebAdapter(ToolAdapter):
    """Adapter for WhatWeb web stack identification."""

    name = "whatweb"
    category = "web"
    description = "Identify web servers, frameworks, CMS platforms, and HTTP headers"
    kali_package = "whatweb"

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        clean = _ANSI_RE.sub("", stdout or "")
        entries = [line.strip() for line in clean.splitlines() if line.strip()]
        technologies: list[str] = []
        for entry in entries:
            for bracket in re.findall(r"\[([^\]]+)\]", entry):
                technologies.append(bracket)
        return {
            "tool": self.name,
            "entries": entries,
            "technologies": technologies,
            "raw_stderr": stderr.strip(),
        }
