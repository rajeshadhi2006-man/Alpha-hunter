"""Strict command validation, tool allowlist, and argument policy enforcement."""

from __future__ import annotations

import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from core.scope_manager import ScopeManager

FORBIDDEN_SHELL_TOKENS = ("&&", "||", ";", "|", "`", "$(", "${", "\n", "\r", "\x00")
FORBIDDEN_EXECUTABLES = {
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ksh",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "python",
    "python3",
    "perl",
    "ruby",
}

# Explicit allowlist of supported security tools and their Kali install hints
ALLOWED_TOOLS: dict[str, dict[str, object]] = {
    "nmap": {"pkg": "nmap", "requires_target": True, "banned_flags": {"--interactive", "-iL"}},
    "nc": {"pkg": "netcat-traditional", "requires_target": True, "banned_flags": {"-e", "-c"}},
    "tshark": {"pkg": "tshark", "requires_target": False, "banned_flags": set()},
    "capinfos": {"pkg": "wireshark-common", "requires_target": True, "banned_flags": set()},
    "whatweb": {"pkg": "whatweb", "requires_target": True, "banned_flags": set()},
    "nuclei": {"pkg": "nuclei", "requires_target": True, "banned_flags": {"-l"}},
    "nikto": {"pkg": "nikto", "requires_target": True, "banned_flags": set()},
    "gobuster": {"pkg": "gobuster", "requires_target": True, "banned_flags": set()},
    "zaproxy": {"pkg": "zaproxy", "requires_target": True, "banned_flags": set()},
    "exiftool": {"pkg": "libimage-exiftool-perl", "requires_target": True, "banned_flags": set()},
    "binwalk": {"pkg": "binwalk", "requires_target": True, "banned_flags": set()},
    "steghide": {"pkg": "steghide", "requires_target": True, "banned_flags": set()},
    "zsteg": {"pkg": "ruby-zsteg", "requires_target": True, "banned_flags": set()},
    "strings": {"pkg": "binutils", "requires_target": True, "banned_flags": set()},
    "file": {"pkg": "file", "requires_target": True, "banned_flags": set()},
    "foremost": {"pkg": "foremost", "requires_target": True, "banned_flags": set()},
    "vol": {"pkg": "volatility3", "requires_target": True, "banned_flags": set()},
    "openssl": {"pkg": "openssl", "requires_target": True, "banned_flags": set()},
    "john": {"pkg": "john", "requires_target": True, "banned_flags": set()},
    "hashcat": {"pkg": "hashcat", "requires_target": True, "banned_flags": set()},
    "gdb": {"pkg": "gdb", "requires_target": True, "banned_flags": {"-ex", "--eval-command"}},
    "r2": {"pkg": "radare2", "requires_target": True, "banned_flags": set()},
    "readelf": {"pkg": "binutils", "requires_target": True, "banned_flags": set()},
    "objdump": {"pkg": "binutils", "requires_target": True, "banned_flags": set()},
    "journalctl": {"pkg": "systemd", "requires_target": False, "banned_flags": set()},
    "grep": {"pkg": "grep", "requires_target": True, "banned_flags": set()},
    "awk": {"pkg": "gawk", "requires_target": True, "banned_flags": set()},
    "curl": {"pkg": "curl", "requires_target": True, "banned_flags": {"-K", "--config"}},
    "internal_http": {"pkg": "builtin", "requires_target": True, "banned_flags": set()},
    "internal_log_parser": {"pkg": "builtin", "requires_target": True, "banned_flags": set()},
    "internal_netinfo": {"pkg": "builtin", "requires_target": False, "banned_flags": set()},
    "internal_ctf_crypto": {"pkg": "builtin", "requires_target": False, "banned_flags": set()},
    "internal_ctf_stego": {"pkg": "builtin", "requires_target": True, "banned_flags": set()},
}

_AWK_DANGEROUS_RE = re.compile(r"\b(system|getline)\s*\(", re.IGNORECASE)


@dataclass
class ValidationResult:
    """Outcome of strict command validation."""

    valid: bool
    reason: str
    tool_name: str
    executable_path: str | None
    normalized_argv: list[str]
    install_hint: str = ""


class CommandValidator:
    """Validates structured commands against allowlist, policies, and scope."""

    def __init__(self, scope_manager: ScopeManager, allowlist: dict[str, dict[str, object]] | None = None) -> None:
        self.scope_manager = scope_manager
        self.allowlist = allowlist or ALLOWED_TOOLS

    @staticmethod
    def install_instruction(tool_name: str) -> str:
        """Return Kali Linux installation instructions for a tool."""
        spec = ALLOWED_TOOLS.get(tool_name, {})
        pkg = spec.get("pkg", tool_name)
        if pkg == "builtin":
            return "Built-in ALPHA HUNTER Python analyzer."
        return f"Install on Kali Linux: sudo apt update && sudo apt install -y {pkg}"

    def validate(
        self,
        tool_name: str,
        arguments: list[str],
        target: str | None = None,
        require_installed: bool = True,
    ) -> ValidationResult:
        """Validate tool allowlist, executable resolution, arguments, and target scope."""
        tool = (tool_name or "").strip().lower()
        if not tool:
            return ValidationResult(False, "Tool name cannot be empty.", tool, None, [])

        if tool in FORBIDDEN_EXECUTABLES or tool not in self.allowlist:
            return ValidationResult(
                False,
                f"Tool '{tool}' is not on the ALPHA HUNTER allowlist.",
                tool,
                None,
                [],
            )

        if not isinstance(arguments, list) or not all(isinstance(a, str) for a in arguments):
            return ValidationResult(
                False,
                "Arguments must be a structured list of strings, never a raw shell string.",
                tool,
                None,
                [],
            )

        spec = self.allowlist[tool]
        banned_flags: set[str] = spec.get("banned_flags", set())  # type: ignore[assignment]

        cleaned_args: list[str] = []
        for arg in arguments:
            if not arg:
                continue
            for token in FORBIDDEN_SHELL_TOKENS:
                if token in arg:
                    return ValidationResult(
                        False,
                        f"Forbidden shell metacharacter or chaining token {token!r} in argument {arg!r}.",
                        tool,
                        None,
                        [],
                    )
            flag_head = arg.split("=", 1)[0]
            if flag_head in banned_flags:
                return ValidationResult(
                    False,
                    f"Flag '{flag_head}' is restricted by security policy for tool '{tool}'.",
                    tool,
                    None,
                    [],
                )
            if tool == "awk" and _AWK_DANGEROUS_RE.search(arg):
                return ValidationResult(
                    False,
                    "awk command execution functions (system/getline) are blocked by policy.",
                    tool,
                    None,
                    [],
                )
            if tool == "nmap" and ("--script=" in arg or arg == "--script"):
                # Allow only safe default/discovery/vuln read-only scripts, never brute/exploit/dos
                script_val = arg.split("=", 1)[1] if "=" in arg else ""
                if any(bad in script_val.lower() for bad in ("exploit", "dos", "brute", "intrusive")):
                    return ValidationResult(
                        False,
                        f"Unsafe Nmap script category blocked by policy: {script_val!r}",
                        tool,
                        None,
                        [],
                    )
            cleaned_args.append(arg)

        # Scope enforcement
        requires_target = bool(spec.get("requires_target", True))
        if requires_target and not target:
            return ValidationResult(
                False,
                f"Tool '{tool}' requires an explicitly scoped target.",
                tool,
                None,
                [],
            )
        if target:
            in_scope, scope_msg = self.scope_manager.is_in_scope(target)
            if not in_scope:
                return ValidationResult(False, f"Scope violation: {scope_msg}", tool, None, [])

        # Built-in Python analyzers do not spawn external binaries
        if tool.startswith("internal_"):
            return ValidationResult(
                True,
                "Validated built-in analyzer.",
                tool,
                tool,
                [tool, *cleaned_args],
            )

        exe_path = shutil.which(tool)
        if require_installed and not exe_path:
            return ValidationResult(
                False,
                f"Tool '{tool}' is not installed or not found in PATH.",
                tool,
                None,
                [],
                install_hint=self.install_instruction(tool),
            )

        executable = exe_path or tool
        # Prevent running an argument that duplicates the binary name
        if cleaned_args and Path(cleaned_args[0]).name.lower() == tool:
            cleaned_args = cleaned_args[1:]

        return ValidationResult(
            True,
            "Command validated successfully.",
            tool,
            executable,
            [executable, *cleaned_args],
            install_hint=self.install_instruction(tool),
        )
