"""Interactive prompt helpers using Prompt Toolkit and Rich."""

from __future__ import annotations

import getpass

from prompt_toolkit import PromptSession
from prompt_toolkit.history import InMemoryHistory
from rich.console import Console


class TerminalPrompter:
    """Handles interactive command-line input with graceful fallback."""

    def __init__(self, console: Console) -> None:
        self.console = console
        self._history = InMemoryHistory()
        try:
            self._session: PromptSession[str] | None = PromptSession(history=self._history)
        except Exception:
            self._session = None

    def ask(self, prompt_text: str = "alpha-hunter > ") -> str:
        """Read a line of user input."""
        if self._session is not None:
            try:
                return self._session.prompt(prompt_text)
            except (EOFError, KeyboardInterrupt):
                raise
            except Exception:
                pass
        return input(prompt_text)

    def ask_secret(self, prompt_text: str = "Enter API key > ") -> str:
        """Read a sensitive credential without echoing it to the terminal."""
        if self._session is not None:
            try:
                return self._session.prompt(prompt_text, is_password=True)
            except (EOFError, KeyboardInterrupt):
                raise
            except Exception:
                pass
        return getpass.getpass(prompt_text)

    def ask_approval_choice(self) -> str:
        """Prompt user for explicit execution approval decision."""
        self.console.print(
            "\n[bold yellow][APPROVAL REQUIRED][/bold yellow] "
            "[1] Approve  [2] Reject  [3] Explain  [4] Modify parameters  [5] Cancel"
        )
        return self.ask("Select option [1-5] > ").strip()
