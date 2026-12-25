"""TShark / Wireshark CLI packet capture analysis adapter."""

from __future__ import annotations

from typing import Any

from tools.base import ToolAdapter


class TSharkAdapter(ToolAdapter):
    """Adapter for TShark PCAP inspection."""

    name = "tshark"
    category = "forensics"
    description = "Packet capture inspection, protocol hierarchy, and stream extraction"
    kali_package = "tshark"

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        lines = [line.rstrip() for line in (stdout or "").splitlines() if line.strip()]
        return {
            "tool": self.name,
            "line_count": len(lines),
            "records": lines[:200],
            "raw_stderr": stderr.strip(),
        }


class CapinfosAdapter(ToolAdapter):
    """Adapter for Wireshark capinfos PCAP summary utility."""

    name = "capinfos"
    category = "forensics"
    description = "Wireshark capture file statistics and integrity metadata"
    kali_package = "wireshark-common"

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        metadata: dict[str, str] = {}
        for line in (stdout or "").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                metadata[k.strip()] = v.strip()
        return {"tool": self.name, "metadata": metadata, "raw_stderr": stderr.strip()}
