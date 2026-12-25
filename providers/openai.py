"""OpenAI provider adapter."""

from __future__ import annotations

import json
import time
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from providers.base import AIProvider, ProviderError, extract_json_object

T = TypeVar("T", bound=BaseModel)


class OpenAIProvider(AIProvider):
    """OpenAI Chat Completions provider with Pydantic validation."""

    name = "openai"

    DEFAULT_BASE_URL = "https://api.openai.com/v1"

    def __init__(
        self,
        api_key: str,
        model: str = "gpt-4o-mini",
        base_url: str = "",
        provider_name: str = "openai",
    ) -> None:
        self.name = provider_name
        self._api_key = api_key.strip()
        self.model = model
        self._base_url = base_url.strip() or self.DEFAULT_BASE_URL
        self._client = None

    def _get_client(self):
        if not self._api_key:
            raise ProviderError("OPENAI_API_KEY is not configured.")
        if self._client is None:
            from openai import OpenAI

            self._client = OpenAI(
                api_key=self._api_key,
                base_url=self._base_url,
                timeout=15.0,
                max_retries=1,
            )
        return self._client

    GROQ_PREFERRED_MODELS = (
        "qwen/qwen3.8-27b",
        "openai/gpt-oss-20b",
        "openai/gpt-oss-120b",
        "llama-3.3-70b-versatile",
        "llama-3.1-8b-instant",
    )

    def _pick_groq_fallback_model(self, client) -> str | None:
        try:
            available = {m.id for m in client.models.list().data}
            for candidate in self.GROQ_PREFERRED_MODELS:
                if candidate in available and candidate != self.model:
                    return candidate
        except Exception:
            pass
        return None

    def check_connectivity(self) -> tuple[bool, str]:
        if not self._api_key:
            return False, f"{self.name.upper()}_API_KEY not set"
        try:
            from openai import OpenAI

            probe = OpenAI(api_key=self._api_key, base_url=self._base_url, timeout=5.0)
            if self.name == "groq" or "/" in self.model:
                available = {m.id for m in probe.models.list().data}
                if self.model not in available:
                    for candidate in self.GROQ_PREFERRED_MODELS:
                        if candidate in available:
                            self.model = candidate
                            break
                    else:
                        return False, f"Model '{self.model}' not available for this API key."
                return True, "Connected"

            probe.models.retrieve(self.model)
            return True, "Connected"
        except Exception as exc:
            msg = str(exc).replace(self._api_key, "[REDACTED]")
            return False, f"Connection error: {msg[:120]}"

    def _call_with_retry(self, fn):
        last_exc: Exception | None = None
        for attempt in range(2):
            try:
                return fn()
            except Exception as exc:
                last_exc = exc
                lower = str(exc).lower()
                if any(k in lower for k in ("insufficient_quota", "no credits", "billing")):
                    break
                if "429" in lower or "rate" in lower:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                break
        msg = str(last_exc or "Unknown OpenAI error").replace(self._api_key, "[REDACTED]")
        raise ProviderError(f"OpenAI request failed: {msg}")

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
            return client.chat.completions.create(
                model=self.model,
                response_format={"type": "json_object"},
                temperature=0.1,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": prompt},
                ],
            )

        resp = self._call_with_retry(_run)
        content = resp.choices[0].message.content or ""
        try:
            return response_schema.model_validate(extract_json_object(content))
        except ValidationError as exc:
            raise ProviderError(f"OpenAI structured output validation failed: {exc}") from exc

    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        client = self._get_client()

        def _run():
            return client.chat.completions.create(
                model=self.model,
                temperature=0.2,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            )

        resp = self._call_with_retry(_run)
        return (resp.choices[0].message.content or "").strip()
