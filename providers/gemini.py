"""Google Gemini provider adapter using google-genai."""

from __future__ import annotations

import time
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from providers.base import AIProvider, ProviderError, extract_json_object

T = TypeVar("T", bound=BaseModel)


class GeminiProvider(AIProvider):
    """Google Gemini API provider with Pydantic structured output validation."""

    name = "gemini"

    def __init__(self, api_key: str, model: str = "gemini-2.5-flash") -> None:
        self._api_key = api_key.strip()
        self.model = model
        self._client = None

    def _get_client(self, timeout_ms: int = 30000):
        if not self._api_key:
            raise ProviderError("GEMINI_API_KEY is not configured.")
        if self._client is None:
            from google import genai
            from google.genai import types

            self._client = genai.Client(
                api_key=self._api_key,
                http_options=types.HttpOptions(timeout=timeout_ms),
            )
        return self._client

    def check_connectivity(self) -> tuple[bool, str]:
        if not self._api_key:
            return False, "GEMINI_API_KEY not set"
        try:
            from google import genai
            from google.genai import types

            probe_client = genai.Client(
                api_key=self._api_key,
                http_options=types.HttpOptions(timeout=5000),
            )
            probe_client.models.get(model=self.model)
            return True, "Connected"
        except Exception as exc:
            msg = str(exc)
            if self._api_key in msg:
                msg = msg.replace(self._api_key, "[REDACTED]")
            return False, f"Connection error: {msg[:120]}"

    def _call_with_retry(self, fn):
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                return fn()
            except Exception as exc:
                last_exc = exc
                lower = str(exc).lower()
                if "429" in lower or "resource_exhausted" in lower or "rate" in lower:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                break
        err_msg = str(last_exc or "Unknown Gemini error")
        if self._api_key and self._api_key in err_msg:
            err_msg = err_msg.replace(self._api_key, "[REDACTED]")
        raise ProviderError(f"Gemini request failed: {err_msg}")

    def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        response_schema: type[T],
    ) -> T:
        from google.genai import types

        client = self._get_client()

        def _run():
            return client.models.generate_content(
                model=self.model,
                contents=user_prompt,
                config=types.GenerateContentConfig(
                    system_instruction=system_prompt,
                    response_mime_type="application/json",
                    response_schema=response_schema,
                    temperature=0.1,
                ),
            )

        response = self._call_with_retry(_run)
        if getattr(response, "parsed", None) is not None and isinstance(response.parsed, response_schema):
            return response.parsed
        raw = getattr(response, "text", "") or ""
        try:
            return response_schema.model_validate(extract_json_object(raw))
        except ValidationError as exc:
            raise ProviderError(f"Gemini structured output validation failed: {exc}") from exc

    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        from google.genai import types

        client = self._get_client()

        def _run():
            return client.models.generate_content(
                model=self.model,
                contents=user_prompt,
                config=types.GenerateContentConfig(
                    system_instruction=system_prompt,
                    temperature=0.2,
                ),
            )

        response = self._call_with_retry(_run)
        return (getattr(response, "text", "") or "").strip()
