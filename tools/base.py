"""Base interface for all ALPHA HUNTER security tool adapters."""

from __future__ import annotations

import shutil
from abc import ABC, abstractmethod
from typing import Any

from core.command_engine import CommandExecutionEngine, ExecutionResult
from core.command_validator import CommandValidator


class ToolAdapter(ABC):
    """Abstract adapter wrapping a Kali Linux or built-in security tool."""

    name: str
    category: str
    description: str
    kali_package: str
    is_builtin: bool = False

    def is_installed(self) -> bool:
        """Check whether the underlying executable is installed."""
        if self.is_builtin:
            return True
        return shutil.which(self.name) is not None

    def executable_path(self) -> str | None:
        """Return resolved executable path if available."""
        if self.is_builtin:
            return self.name
        return shutil.which(self.name)

    def install_instructions(self) -> str:
        """Return installation guidance when tool is missing."""
        if self.is_builtin:
            return "Built-in Python analyzer (always available)."
        return CommandValidator.install_instruction(self.name)

    def execute(
        self,
        engine: CommandExecutionEngine,
        arguments: list[str],
        target: str | None = None,
        approved: bool = False,
        timeout: int | None = None,
    ) -> ExecutionResult:
        """Run the tool through the controlled CommandExecutionEngine."""
        return engine.execute(
            tool_name=self.name,
            arguments=arguments,
            target=target,
            timeout=timeout,
            approved=approved,
        )

    @abstractmethod
    def parse_output(self, stdout: str, stderr: str = "") -> dict[str, Any]:
        """Parse raw tool stdout/stderr into structured evidence."""
