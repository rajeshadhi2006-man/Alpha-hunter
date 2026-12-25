"""Evidence packaging and validation from real tool execution results."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from core.command_engine import ExecutionResult
from tools.registry import ToolRegistry


@dataclass
class EvidenceBundle:
    """Validated evidence derived directly from a real tool execution."""

    tool_name: str
    target: str | None
    command: list[str]
    executed: bool
    exit_code: int | None
    parsed: dict[str, Any]
    raw_stdout_excerpt: str
    raw_stderr_excerpt: str


def collect_evidence(
    registry: ToolRegistry,
    result: ExecutionResult,
) -> EvidenceBundle:
    """Parse real command output through the matching tool adapter."""
    adapter = registry.get(result.tool_name)
    if adapter and result.executed:
        parsed = adapter.parse_output(result.stdout, result.stderr)
    else:
        parsed = {"tool": result.tool_name, "executed": False, "error": result.error_message}

    return EvidenceBundle(
        tool_name=result.tool_name,
        target=result.target,
        command=result.command,
        executed=result.executed,
        exit_code=result.exit_code,
        parsed=parsed,
        raw_stdout_excerpt=(result.stdout or "")[:2000],
        raw_stderr_excerpt=(result.stderr or "")[:500],
    )
