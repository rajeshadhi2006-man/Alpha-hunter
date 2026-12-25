"""Nikto web server scanner adapter."""

from __future__ import annotations

from typing import Any

from tools.base import ToolAdapter


class NiktoAdapter(ToolAdapter):
    """Adapter for Nikto web server configuration and file checks."""

    name = "nikto"
    category = "web"
    description = "Web server misconfiguration, header, and outdated component checks"
    kali_package = "nikto"

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        findings: list[str] = []
        target_info: list[str] = []
        for line in (stdout or "").splitlines():
            stripped = line.strip()
            if stripped.startswith("+ "):
                body = stripped[2:].strip()
                if body.startswith(("Target IP:", "Target Hostname:", "Target Port:", "Start Time:")):
                    target_info.append(body)
                else:
                    findings.append(body)
        return {
            "tool": self.name,
            "target_info": target_info,
            "findings": findings,
            "raw_stderr": stderr.strip(),
        }
