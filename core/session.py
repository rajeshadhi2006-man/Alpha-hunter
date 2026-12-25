"""Active investigation session state and scope coordination."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from core.memory import MemoryManager
from core.scope_manager import ScopeManager


@dataclass
class InvestigationSession:
    """Binds a SQLite session ID, isolated ScopeManager, and MemoryManager."""

    session_id: int
    memory: MemoryManager
    scope: ScopeManager
    title: str
    last_parsed_evidence: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def start_new(
        cls,
        memory: MemoryManager,
        title: str,
        pre_authorized: list[str] | None = None,
    ) -> "InvestigationSession":
        """Create a fresh persistent session in SQLite."""
        scope = ScopeManager(pre_authorized=pre_authorized or [])
        session_id = memory.create_session(title=title, scope=scope.list_scope())
        return cls(session_id=session_id, memory=memory, scope=scope, title=title)

    @classmethod
    def resume_latest(
        cls,
        memory: MemoryManager,
        pre_authorized: list[str] | None = None,
    ) -> "InvestigationSession | None":
        """Resume the most recent investigation session from SQLite."""
        latest = memory.get_latest_session()
        if not latest:
            return None
        combined_scope = list(dict.fromkeys([*(pre_authorized or []), *latest.get("scope", [])]))
        scope = ScopeManager(pre_authorized=combined_scope)
        return cls(
            session_id=int(latest["id"]),
            memory=memory,
            scope=scope,
            title=str(latest["title"]),
        )

    def authorize_target(self, target: str) -> None:
        """Add an explicitly approved target to session scope and persist it."""
        entry = self.scope.add_target(target)
        self.memory.update_session_scope(self.session_id, entry.raw, self.scope.list_scope())

    def context(self) -> dict[str, Any]:
        """Return isolated context for this session only."""
        return self.memory.get_session_context(self.session_id)
