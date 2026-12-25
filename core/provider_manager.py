"""AI provider selection, switching, and connectivity verification."""

from __future__ import annotations

from core.config import DEFAULT_MODELS, GROQ_BASE_URL, AppConfig
from providers.anthropic import AnthropicProvider
from providers.base import AIProvider, ProviderError
from providers.gemini import GeminiProvider
from providers.openai import OpenAIProvider


class ProviderManager:
    """Factory and lifecycle manager for AI providers."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self._provider: AIProvider | None = None

    def get_provider(self) -> AIProvider:
        """Return the active AI provider instance."""
        if self._provider is None:
            self._provider = self._build_provider(self.config.ai_provider, self.config.ai_model)
        return self._provider

    def switch_provider(self, provider_name: str, model: str | None = None) -> AIProvider:
        """Switch the active AI provider and optionally model at runtime."""
        normalized = provider_name.strip().lower()
        if normalized not in {"gemini", "groq", "openai", "anthropic"}:
            raise ProviderError(f"Unsupported AI provider: {provider_name}")
        target_model = model or DEFAULT_MODELS[normalized]
        self.config.ai_provider = normalized  # type: ignore[assignment]
        self.config.ai_model = target_model
        self._provider = self._build_provider(normalized, target_model)
        return self._provider

    def test_connectivity(self) -> tuple[bool, str]:
        """Verify whether the active AI provider is configured and reachable."""
        try:
            provider = self.get_provider()
            ok, detail = provider.check_connectivity()
            self.config.ai_model = provider.model
            return ok, detail
        except Exception as exc:
            return False, str(exc)

    def _build_provider(self, provider_name: str, model: str) -> AIProvider:
        if provider_name == "gemini":
            return GeminiProvider(api_key=self.config.gemini_api_key, model=model)
        if provider_name == "groq":
            return OpenAIProvider(
                api_key=self.config.groq_api_key or self.config.openai_api_key,
                model=model,
                base_url=GROQ_BASE_URL,
                provider_name="groq",
            )
        if provider_name == "openai":
            return OpenAIProvider(
                api_key=self.config.openai_api_key,
                model=model,
                base_url=self.config.openai_base_url,
            )
        if provider_name == "anthropic":
            return AnthropicProvider(api_key=self.config.anthropic_api_key, model=model)
        raise ProviderError(f"Unsupported provider '{provider_name}'")
