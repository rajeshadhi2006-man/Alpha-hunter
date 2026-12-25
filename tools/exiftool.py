"""ExifTool metadata inspection adapter."""

from __future__ import annotations

from typing import Any

from tools.base import ToolAdapter


class ExifToolAdapter(ToolAdapter):
    """Adapter for ExifTool file metadata and hidden tag inspection."""

    name = "exiftool"
    category = "forensics"
    description = "Inspect image/document metadata, comments, GPS, and embedded indicators"
    kali_package = "libimage-exiftool-perl"

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        tags: dict[str, str] = {}
        suspicious: list[str] = []
        for line in (stdout or "").splitlines():
            if ":" in line:
                key, val = line.split(":", 1)
                k = key.strip()
                v = val.strip()
                tags[k] = v
                if k.lower() in {"comment", "user comment", "gps position", "warning", "software"}:
                    suspicious.append(f"{k}: {v}")
        return {
            "tool": self.name,
            "tags": tags,
            "notable_tags": suspicious,
            "raw_stderr": stderr.strip(),
        }
