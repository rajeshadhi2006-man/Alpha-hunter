"""Additional Kali security tool adapters and built-in Python analyzers."""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

import httpx

from core.command_engine import CommandExecutionEngine, ExecutionResult
from tools.base import ToolAdapter


class _GenericLineToolAdapter(ToolAdapter):
    """Shared structured line-based adapter for standard CLI utilities."""

    def __init__(self, name: str, category: str, description: str, kali_package: str) -> None:
        self.name = name
        self.category = category
        self.description = description
        self.kali_package = kali_package

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        lines = [line.rstrip() for line in (stdout or "").splitlines() if line.strip()]
        return {
            "tool": self.name,
            "line_count": len(lines),
            "lines": lines[:250],
            "raw_stderr": stderr.strip(),
        }


def build_standard_system_adapters() -> list[ToolAdapter]:
    """Create modular adapters for all supported Kali system utilities."""
    specs = [
        ("nc", "network", "Netcat port reachability and service banner inspection", "netcat-traditional"),
        ("zaproxy", "web", "OWASP ZAP baseline web application inspection", "zaproxy"),
        ("binwalk", "forensics", "Firmware and embedded file signature extraction", "binwalk"),
        ("strings", "forensics", "Extract printable ASCII/Unicode strings from binaries or images", "binutils"),
        ("file", "forensics", "Identify file magic header and binary format", "file"),
        ("foremost", "forensics", "File carving and data recovery from disk/capture images", "foremost"),
        ("vol", "forensics", "Volatility 3 memory forensics framework", "volatility3"),
        ("openssl", "crypto", "TLS/X.509 certificate, cipher, and digest inspection", "openssl"),
        ("john", "crypto", "John the Ripper hash format and audit inspection", "john"),
        ("hashcat", "crypto", "Hashcat OpenCL/CUDA capability and audit inspection", "hashcat"),
        ("gdb", "reverse", "GNU Debugger static/controlled binary inspection", "gdb"),
        ("r2", "reverse", "Radare2 binary analysis and symbol inspection", "radare2"),
        ("readelf", "reverse", "ELF binary header, section, and security flag inspection", "binutils"),
        ("objdump", "reverse", "Disassembly and object section inspection", "binutils"),
        ("journalctl", "soc", "Systemd journal log querying and incident triage", "systemd"),
        ("grep", "soc", "Pattern matching across security and audit logs", "grep"),
        ("awk", "soc", "Structured field extraction across log streams", "gawk"),
        ("curl", "web", "HTTP header and endpoint response inspection", "curl"),
    ]
    return [_GenericLineToolAdapter(*spec) for spec in specs]


class InternalHTTPAdapter(ToolAdapter):
    """Built-in safe HTTP security header and TLS posture analyzer using httpx."""

    name = "internal_http"
    category = "web"
    description = "Analyze HTTP status, redirects, cookies, and security headers"
    kali_package = "builtin"
    is_builtin = True

    SECURITY_HEADERS = (
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    )

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        url = target or (arguments[0] if arguments else "")
        validation = engine.validator.validate(self.name, arguments, target=url, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=url,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        try:
            with httpx.Client(follow_redirects=True, timeout=float(timeout or 15)) as client:
                resp = client.get(url)
            headers_lower = {k.lower(): v for k, v in resp.headers.items()}
            missing = [h for h in self.SECURITY_HEADERS if h not in headers_lower]
            disclosed = {
                k: headers_lower[k]
                for k in ("server", "x-powered-by", "x-aspnet-version")
                if k in headers_lower
            }
            payload = {
                "url": str(resp.url),
                "status_code": resp.status_code,
                "headers": dict(resp.headers),
                "missing_security_headers": missing,
                "information_disclosure_headers": disclosed,
                "uses_https": str(resp.url).startswith("https://"),
            }
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, url],
                target=url,
                executed=True,
                exit_code=0,
                stdout=json.dumps(payload, indent=2),
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=int(resp.elapsed.total_seconds() * 1000),
            )
        except Exception as exc:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, url],
                target=url,
                executed=True,
                exit_code=1,
                stdout="",
                stderr=str(exc),
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=str(exc),
            )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}


class InternalLogParserAdapter(ToolAdapter):
    """Built-in SOC authentication and system log analyzer."""

    name = "internal_log_parser"
    category = "soc"
    description = "Analyze authentication, syslog, and application logs for suspicious patterns"
    kali_package = "builtin"
    is_builtin = True

    _FAILED_RE = re.compile(
        r"(?:failed password|authentication failure|invalid user|failed login|unauthorized)",
        re.IGNORECASE,
    )
    _SUDO_RE = re.compile(r"\bsudo\b.*?(?:COMMAND=|incorrect password)", re.IGNORECASE)
    _IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        if not approved:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        log_path_str = target or (arguments[0] if arguments else "")
        validation = engine.validator.validate(self.name, arguments, target=log_path_str, require_installed=False)
        if not validation.valid:
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, *arguments],
                target=log_path_str,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
            )

        log_path = Path(log_path_str)
        if not log_path.exists() or not log_path.is_file():
            return ExecutionResult(
                tool_name=self.name,
                command=[self.name, log_path_str],
                target=log_path_str,
                executed=False,
                exit_code=1,
                stdout="",
                stderr=f"Log file not found: {log_path_str}",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=f"Log file does not exist: {log_path_str}",
            )

        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        failed_lines: list[str] = []
        sudo_lines: list[str] = []
        ip_counter: Counter[str] = Counter()

        for line in lines:
            if self._FAILED_RE.search(line):
                failed_lines.append(line)
                for ip in self._IP_RE.findall(line):
                    ip_counter[ip] += 1
            if self._SUDO_RE.search(line):
                sudo_lines.append(line)

        summary = {
            "file": str(log_path),
            "total_lines": len(lines),
            "failed_auth_count": len(failed_lines),
            "sudo_event_count": len(sudo_lines),
            "top_source_ips": ip_counter.most_common(10),
            "sample_failed_events": failed_lines[:15],
            "sample_sudo_events": sudo_lines[:10],
        }
        return ExecutionResult(
            tool_name=self.name,
            command=[self.name, str(log_path)],
            target=str(log_path),
            executed=True,
            exit_code=0,
            stdout=json.dumps(summary, indent=2),
            stderr="",
            timed_out=False,
            cancelled=False,
            truncated=False,
            duration_ms=5,
        )

    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        try:
            data = json.loads(stdout or "{}")
            if isinstance(data, dict):
                return {"tool": self.name, **data}
        except json.JSONDecodeError:
            pass
        return {"tool": self.name, "raw": stdout, "raw_stderr": stderr}
