"""Nmap network scanner adapter and output parser."""

from __future__ import annotations

import re
from typing import Any

from tools.base import ToolAdapter

_PORT_LINE_RE = re.compile(
    r"^(\d+)/(tcp|udp)\s+(\S+)\s+(\S+)(?:\s+(.*))?$",
    re.IGNORECASE,
)
_OS_LINE_RE = re.compile(r"^(?:OS details|Running):\s*(.+)$", re.IGNORECASE)


class NmapAdapter(ToolAdapter):
    """Adapter for Nmap port scanning and service version detection."""

    name = "nmap"
    category = "network"
    description = "Network discovery, port scanning, and service version fingerprinting"
    kali_package = "nmap"

    @staticmethod
    def build_service_scan_args(target: str, top_ports: int = 100, ports: str | None = None) -> list[str]:
        """Build safe structured arguments for Nmap service discovery."""
        args = ["-sV", "-T4"]
        if ports:
            args.extend(["-p", ports])
        else:
            args.extend(["--top-ports", str(top_ports)])
        args.append(target)
        return args

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        """Parse Nmap text output into structured host, port, service, and OS records."""
        open_ports: list[dict[str, str]] = []
        os_guesses: list[str] = []
        host_up = "Host is up" in (stdout or "")

        for raw_line in (stdout or "").splitlines():
            line = raw_line.strip()
            match = _PORT_LINE_RE.match(line)
            if match:
                port, proto, state, service, version = match.groups()
                open_ports.append(
                    {
                        "port": port,
                        "protocol": proto.lower(),
                        "state": state.lower(),
                        "service": service,
                        "version": (version or "").strip(),
                    }
                )
                continue
            os_match = _OS_LINE_RE.match(line)
            if os_match:
                os_guesses.append(os_match.group(1).strip())

        return {
            "tool": self.name,
            "host_up": host_up,
            "open_ports": [p for p in open_ports if "open" in p["state"]],
            "all_ports": open_ports,
            "os_guesses": os_guesses,
            "raw_stderr": stderr.strip(),
        }
