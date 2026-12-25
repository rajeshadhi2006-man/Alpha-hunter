"""Abstract AI provider interface and shared JSON extraction helpers."""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from typing import TypeVar

from pydantic import BaseModel

T = TypeVar("T", bound=BaseModel)


class ProviderError(RuntimeError):
    """Raised when an AI provider fails or is unreachable."""


class AIProvider(ABC):
    """Provider-independent interface for LLM intelligence backends."""

    name: str
    model: str

    @abstractmethod
    def check_connectivity(self) -> tuple[bool, str]:
        """Verify API key presence and basic provider readiness."""

    @abstractmethod
    def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: type[T],
    ) -> T:
        """Generate a response strictly validated against a Pydantic schema."""

    @abstractmethod
    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        """Generate a natural-language explanation or summary."""


def extract_json_object(raw_text: str) -> dict:
    """Safely extract a JSON object from raw model text."""
    text = (raw_text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            return data
    except json.JSONDecodeError:
        pass

    match = re.search(r"\{.*\}", text, flags=re.DOTALL)
    if match:
        try:
            data = json.loads(match.group(0))
            if isinstance(data, dict):
                return data
        except json.JSONDecodeError as exc:
            raise ProviderError(f"Model returned malformed JSON: {exc}") from exc
    raise ProviderError("Model response did not contain a valid JSON object.")
