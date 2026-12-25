"""Anthropic Claude provider adapter."""

from __future__ import annotations

import json
import time
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from providers.base import AIProvider, ProviderError, extract_json_object

T = TypeVar("T", bound=BaseModel)


class AnthropicProvider(AIProvider):
    """Anthropic Claude Messages API provider with Pydantic validation."""

    name = "anthropic"

    def __init__(self, api_key: str, model: str = "claude-3-5-sonnet-latest") -> None:
        self._api_key = api_key.strip()
        self.model = model
        self._client = None

    def _get_client(self):
        if not self._api_key:
            raise ProviderError("ANTHROPIC_API_KEY is not configured.")
        if self._client is None:
            from anthropic import Anthropic

            self._client = Anthropic(api_key=self._api_key, timeout=15.0, max_retries=1)
        return self._client

    def check_connectivity(self) -> tuple[bool, str]:
        if not self._api_key:
            return False, "ANTHROPIC_API_KEY not set"
        try:
            from anthropic import Anthropic

            probe = Anthropic(api_key=self._api_key, timeout=5.0)
            probe.models.list(limit=1)
            return True, "Connected"
        except Exception as exc:
            msg = str(exc).replace(self._api_key, "[REDACTED]")
            return False, f"Connection error: {msg[:120]}"

    def _call_with_retry(self, fn):
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                return fn()
            except Exception as exc:
                last_exc = exc
                if "429" in str(exc) or "rate" in str(exc).lower():
                    time.sleep(1.5 * (attempt + 1))
                    continue
                break
        msg = str(last_exc or "Unknown Anthropic error").replace(self._api_key, "[REDACTED]")
        raise ProviderError(f"Anthropic request failed: {msg}")

    def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: type[T],
    ) -> T:
        client = self._get_client()
        schema_hint = json.dumps(response_schema.model_json_schema(), indent=2)
        prompt = (
            f"{user_prompt}\n\n"
            f"Respond ONLY with valid JSON matching this schema:\n{schema_hint}"
        )

        def _run():
            return client.messages.create(
                model=self.model,
                max_tokens=2048,
                temperature=0.1,
                system=system_prompt,
                messages=[{"role": "user", "content": prompt}],
            )

        resp = self._call_with_retry(_run)
        text = "".join(
            block.text for block in resp.content if getattr(block, "type", "") == "text"
        )
        try:
            return response_schema.model_validate(extract_json_object(text))
        except ValidationError as exc:
            raise ProviderError(f"Anthropic structured output validation failed: {exc}") from exc

    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        client = self._get_client()

        def _run():
            return client.messages.create(
                model=self.model,
                max_tokens=2048,
                temperature=0.2,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )

        resp = self._call_with_retry(_run)
        return "".join(
            block.text for block in resp.content if getattr(block, "type", "") == "text"
        ).strip()
