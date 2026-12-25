"""Interactive user approval workflow for planned security operations."""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from typing import Callable

from rich.console import Console

from core.command_validator import CommandValidator
from ui.display import print_ai_reply, print_command_preview, print_error
from ui.prompts import TerminalPrompter


@dataclass
class ApprovalDecision:
    """Result of the user's authorization check for a planned operation."""

    status: str  # "approved" | "rejected" | "cancelled"
    tool_name: str
    arguments: list[str]
    target: str | None


class ApprovalManager:
    """Manages [1] Approve, [2] Reject, [3] Explain, [4] Modify parameters, [5] Cancel."""

    def __init__(
        self,
        console: Console,
        prompter: TerminalPrompter,
        validator: CommandValidator,
        input_fn: Callable[[], str] | None = None,
    ) -> None:
        self.console = console
        self.prompter = prompter
        self.validator = validator
        self._input_fn = input_fn

    def request_approval(
        self,
        tool_name: str,
        arguments: list[str],
        target: str | None,
        purpose: str,
        explanation: str,
        timeout: int = 120,
    ) -> ApprovalDecision:
        """Present command preview and handle interactive approval loop."""
        current_args = list(arguments)

        while True:
            validation = self.validator.validate(
                tool_name=tool_name,
                arguments=current_args,
                target=target,
                require_installed=False,
            )
            if not validation.valid:
                print_error(self.console, "Validation Failed", validation.reason)
                return ApprovalDecision("rejected", tool_name, current_args, target)

            print_command_preview(
                self.console,
                tool_name=tool_name,
                argv=[tool_name, *current_args],
                purpose=purpose,
                target=target,
                timeout=timeout,
            )

            choice = (self._input_fn() if self._input_fn else self.prompter.ask_approval_choice()).strip()

            if choice in {"1", "a", "approve", "y", "yes"}:
                return ApprovalDecision("approved", tool_name, current_args, target)

            if choice in {"2", "r", "reject", "n", "no"}:
                return ApprovalDecision("rejected", tool_name, current_args, target)

            if choice in {"3", "e", "explain"}:
                print_ai_reply(
                    self.console,
                    f"Operation Explanation: {tool_name}",
                    f"{explanation}\n\nTarget Scope: {target or 'Local'}\nArguments: {' '.join(current_args)}",
                )
                continue

            if choice in {"4", "m", "modify"}:
                self.console.print(f"[cyan]Current arguments:[/cyan] {' '.join(current_args)}")
                raw_new = (
                    self._input_fn()
                    if self._input_fn
                    else self.prompter.ask("Enter modified arguments > ")
                )
                try:
                    parsed = shlex.split(raw_new)
                except ValueError as exc:
                    print_error(self.console, "Argument Parse Error", str(exc))
                    continue
                if parsed:
                    current_args = parsed
                continue

            if choice in {"5", "c", "cancel", "q", "quit"}:
                return ApprovalDecision("cancelled", tool_name, current_args, target)

            self.console.print("[yellow]Please choose 1 (Approve), 2 (Reject), 3 (Explain), 4 (Modify), or 5 (Cancel).[/yellow]")
