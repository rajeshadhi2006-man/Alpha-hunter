"""Target extraction, validation, and authorization scope enforcement."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?$"
)
_DANGEROUS_CHARS_RE = re.compile(r"[;&|`$<>\n\r\x00]")


@dataclass
class ScopeEntry:
    """Represents an authorized target entry (IP, CIDR, hostname, URL, or file path)."""

    raw: str
    kind: str  # "ip" | "cidr" | "host" | "url" | "file"
    normalized: str


@dataclass
class ScopeManager:
    """Tracks and enforces authorized assessment scope."""

    authorized_entries: list[ScopeEntry] = field(default_factory=list)
    pre_authorized: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        for item in self.pre_authorized:
            self.add_target(item)

    @staticmethod
    def classify_target(target: str) -> ScopeEntry:
        """Validate and classify a target string into a ScopeEntry."""
        cleaned = (target or "").strip()
        if not cleaned:
            raise ValueError("Target cannot be empty.")
        if _DANGEROUS_CHARS_RE.search(cleaned):
            raise ValueError(f"Target contains forbidden characters: {cleaned!r}")

        # URL check
        if cleaned.startswith(("http://", "https://")):
            parsed = urlparse(cleaned)
            if not parsed.hostname:
                raise ValueError(f"Invalid URL target: {cleaned}")
            return ScopeEntry(raw=cleaned, kind="url", normalized=cleaned.rstrip("/"))

        # IPv4 / IPv6 address
        try:
            ip = ipaddress.ip_address(cleaned)
            return ScopeEntry(raw=cleaned, kind="ip", normalized=str(ip))
        except ValueError:
            pass

        # CIDR network
        if "/" in cleaned and not Path(cleaned).exists():
            try:
                net = ipaddress.ip_network(cleaned, strict=False)
                return ScopeEntry(raw=cleaned, kind="cidr", normalized=str(net))
            except ValueError:
                pass

        # Local file path (for forensics, PCAP, ELF, logs)
        candidate_path = Path(cleaned)
        if candidate_path.exists() or "/" in cleaned or "\\" in cleaned or "." in cleaned and (
            cleaned.endswith((".pcap", ".pcapng", ".log", ".txt", ".png", ".jpg", ".jpeg", ".bin", ".elf", ".img", ".raw", ".pem", ".crt", ".key"))
        ):
            return ScopeEntry(raw=cleaned, kind="file", normalized=str(candidate_path.resolve()))

        # Hostname
        if _HOSTNAME_RE.match(cleaned):
            return ScopeEntry(raw=cleaned, kind="host", normalized=cleaned.lower())

        raise ValueError(f"Unrecognized or unsafe target format: {cleaned!r}")

    def add_target(self, target: str) -> ScopeEntry:
        """Authorize and add a target to the active session scope."""
        entry = self.classify_target(target)
        if not any(e.normalized == entry.normalized and e.kind == entry.kind for e in self.authorized_entries):
            self.authorized_entries.append(entry)
        return entry

    def is_in_scope(self, target: str) -> tuple[bool, str]:
        """Verify whether a target falls inside the explicitly authorized scope."""
        if not target or not target.strip():
            return False, "No target provided."
        try:
            candidate = self.classify_target(target)
        except ValueError as exc:
            return False, str(exc)

        if not self.authorized_entries:
            return False, f"Target '{target}' is not authorized in current scope."

        for entry in self.authorized_entries:
            if candidate.kind == entry.kind and candidate.normalized == entry.normalized:
                return True, f"Matches authorized {entry.kind}: {entry.raw}"

            # IP within authorized CIDR
            if candidate.kind == "ip" and entry.kind == "cidr":
                ip_obj = ipaddress.ip_address(candidate.normalized)
                net_obj = ipaddress.ip_network(entry.normalized, strict=False)
                if ip_obj in net_obj:
                    return True, f"IP {candidate.normalized} is within authorized CIDR {entry.normalized}"

            # URL hostname matching authorized host or IP
            if candidate.kind == "url":
                host = (urlparse(candidate.normalized).hostname or "").lower()
                if entry.kind in {"host", "ip"} and host == entry.normalized.lower():
                    return True, f"URL host {host} matches authorized target {entry.normalized}"
                if entry.kind == "url":
                    entry_host = (urlparse(entry.normalized).hostname or "").lower()
                    if host == entry_host:
                        return True, f"URL host {host} matches authorized URL {entry.normalized}"

            # Host matching URL hostname
            if candidate.kind in {"host", "ip"} and entry.kind == "url":
                entry_host = (urlparse(entry.normalized).hostname or "").lower()
                if candidate.normalized.lower() == entry_host:
                    return True, f"Host {candidate.normalized} matches authorized URL {entry.normalized}"

        return False, (
            f"Target '{target}' is outside the authorized scope "
            f"({', '.join(e.raw for e in self.authorized_entries)})."
        )

    def list_scope(self) -> list[str]:
        """Return human-readable scope targets."""
        return [e.raw for e in self.authorized_entries]
