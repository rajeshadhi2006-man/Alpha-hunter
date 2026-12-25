"""Google Gemini provider adapter using google-genai."""

from __future__ import annotations

import logging
import time
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from providers.base import AIProvider, ProviderError, extract_json_object

T = TypeVar("T", bound=BaseModel)
logger = logging.getLogger("alpha_hunter.gemini")
RECOMMENDED_GEMINI_MODEL = "gemini-3.5-flash-lite"
BACKUP_GEMINI_MODEL = "gemini-3.5-flash"


class GeminiProvider(AIProvider):
    """Google Gemini API provider with Pydantic structured output validation."""

    name = "gemini"

    def __init__(self, api_key: str, model: str = RECOMMENDED_GEMINI_MODEL) -> None:
        self._api_key = api_key.strip()
        self.model = model
        self._client = None

    def _get_client(self, timeout_ms: int = 25000):
        if not self._api_key:
            raise ProviderError("GEMINI_API_KEY is not configured.")
        if self._client is None:
            from google import genai
            from google.genai import types

            self._client = genai.Client(
                api_key=self._api_key,
                http_options=types.HttpOptions(
                    timeout=timeout_ms,
                    retry_options=types.HttpRetryOptions(attempts=1),
                ),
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
                http_options=types.HttpOptions(
                    timeout=10000,
                    retry_options=types.HttpRetryOptions(attempts=1),
                ),
            )
            try:
                probe_client.models.generate_content(
                    model=self.model,
                    contents="Reply with OK.",
                    config=types.GenerateContentConfig(max_output_tokens=4, temperature=0.0),
                )
            except Exception as exc:
                if self._is_model_unavailable(exc) and self.model != RECOMMENDED_GEMINI_MODEL:
                    logger.warning("Model '%s' unavailable; switching to '%s'.", self.model, RECOMMENDED_GEMINI_MODEL)
                    self.model = RECOMMENDED_GEMINI_MODEL
                    probe_client.models.generate_content(
                        model=self.model,
                        contents="Reply with OK.",
                        config=types.GenerateContentConfig(max_output_tokens=4, temperature=0.0),
                    )
                else:
                    raise
            return True, "Connected"
        except Exception as exc:
            msg = str(exc)
            if self._api_key in msg:
                msg = msg.replace(self._api_key, "[REDACTED]")
            return False, f"Connection error: {msg[:120]}"

    @staticmethod
    def _is_model_unavailable(exc: Exception) -> bool:
        lower = str(exc).lower()
        return ("404" in lower or "not_found" in lower) and (
            "no longer available" in lower or "not found" in lower or "deprecated" in lower
        )

    def _call_with_retry(self, fn):
        last_exc: Exception | None = None
        for attempt in range(2):
            try:
                return fn()
            except Exception as exc:
                last_exc = exc
                if self._is_model_unavailable(exc) and self.model != RECOMMENDED_GEMINI_MODEL:
                    logger.warning("Model '%s' returned 404; retrying with '%s'.", self.model, RECOMMENDED_GEMINI_MODEL)
                    self.model = RECOMMENDED_GEMINI_MODEL
                    continue
                lower = str(exc).lower()
                if any(k in lower for k in ("503", "unavailable", "429", "resource_exhausted", "rate")):
                    if self.model == RECOMMENDED_GEMINI_MODEL:
                        logger.warning("Model '%s' busy; failing over to '%s'.", self.model, BACKUP_GEMINI_MODEL)
                        self.model = BACKUP_GEMINI_MODEL
                    time.sleep(0.5)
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
