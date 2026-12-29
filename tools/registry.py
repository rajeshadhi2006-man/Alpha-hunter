"""Central tool registry managing adapters and availability checks."""

from __future__ import annotations

from tools.base import ToolAdapter
from tools.exiftool import ExifToolAdapter
from tools.gobuster import GobusterAdapter
from tools.nikto import NiktoAdapter
from tools.nmap import NmapAdapter
from tools.nuclei import NucleiAdapter
from tools.system_tools import (
    InternalCTFCryptoAdapter,
    InternalCTFStegoAdapter,
    InternalHTTPAdapter,
    InternalLogParserAdapter,
    InternalNetInfoAdapter,
    build_standard_system_adapters,
)
from tools.tshark import CapinfosAdapter, TSharkAdapter
from tools.whatweb import WhatWebAdapter


class ToolRegistry:
    """Discovers, stores, and queries all ALPHA HUNTER security tool adapters."""

    def __init__(self) -> None:
        self._adapters: dict[str, ToolAdapter] = {}
        self._register_defaults()

    def _register_defaults(self) -> None:
        adapters: list[ToolAdapter] = [
            NmapAdapter(),
            WhatWebAdapter(),
            NucleiAdapter(),
            NiktoAdapter(),
            GobusterAdapter(),
            TSharkAdapter(),
            CapinfosAdapter(),
            ExifToolAdapter(),
            InternalHTTPAdapter(),
            InternalLogParserAdapter(),
            InternalNetInfoAdapter(),
            InternalCTFCryptoAdapter(),
            InternalCTFStegoAdapter(),
            *build_standard_system_adapters(),
        ]
        for adapter in adapters:
            self.register(adapter)

    def register(self, adapter: ToolAdapter) -> None:
        """Register a tool adapter by lowercase name."""
        self._adapters[adapter.name.lower()] = adapter

    def get(self, name: str) -> ToolAdapter | None:
        """Look up an adapter by name."""
        return self._adapters.get((name or "").strip().lower())

    def all_adapters(self) -> list[ToolAdapter]:
        """Return all registered adapters."""
        return list(self._adapters.values())

    def available_tool_names(self) -> list[str]:
        """Return names of tools currently available on this host."""
        return [name for name, adapter in self._adapters.items() if adapter.is_installed()]

    def availability_summary(self) -> dict[str, dict[str, str | bool]]:
        """Return availability status and Kali install hints for all registered tools."""
        summary: dict[str, dict[str, str | bool]] = {}
        for name, adapter in sorted(self._adapters.items()):
            installed = adapter.is_installed()
            summary[name] = {
                "category": adapter.category,
                "installed": installed,
                "builtin": adapter.is_builtin,
                "path": adapter.executable_path() or "Not found",
                "install_hint": adapter.install_instructions(),
            }
        return summary
