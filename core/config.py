"""Configuration management and environment validation for ALPHA HUNTER."""

from __future__ import annotations

import logging
import os
import platform
import sys
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import BaseModel, Field, field_validator

SupportedProvider = Literal["gemini", "groq", "openai", "anthropic"]
SupportedLanguage = Literal["english", "tanglish"]

GROQ_BASE_URL = "https://api.groq.com/openai/v1"

DEFAULT_MODELS: dict[str, str] = {
    "gemini": "gemini-3.5-flash-lite",
    "groq": "qwen/qwen3.8-27b",
    "openai": "gpt-4o-mini",
    "anthropic": "claude-3-5-sonnet-latest",
}


def mask_secret(value: str | None) -> str:
    """Return a non-sensitive representation of a secret credential."""
    if not value or not value.strip():
        return "Not configured"
    cleaned = value.strip()
    if len(cleaned) <= 8:
        return "**** (configured)"
    return f"{cleaned[:4]}...{cleaned[-4:]} (configured)"


class SecretRedactingFilter(logging.Filter):
    """Logging filter that strips known API secrets from log records."""

    def __init__(self, secrets: list[str]) -> None:
        super().__init__()
        self._secrets = [s for s in secrets if s and len(s) >= 6]

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        for secret in self._secrets:
            if secret in msg:
                msg = msg.replace(secret, "[REDACTED_CREDENTIAL]")
        record.msg = msg
        record.args = ()
        return True


class AppConfig(BaseModel):
    """Validated runtime configuration for ALPHA HUNTER."""

    ai_provider: SupportedProvider = "gemini"
    ai_model: str = "gemini-3.5-flash-lite"
    gemini_api_key: str = ""
    groq_api_key: str = ""
    openai_api_key: str = ""
    openai_base_url: str = ""
    anthropic_api_key: str = ""
    log_level: str = "INFO"
    save_logs: bool = False
    save_history: bool = True
    ctf_mode: bool = False
    db_path: Path = Path("alpha_hunter.db")
    reports_dir: Path = Path("reports")
    logs_dir: Path = Path("logs")
    language: SupportedLanguage = "english"
    max_output_bytes: int = Field(default=65536, ge=4096, le=1048576)
    default_timeout: int = Field(default=120, ge=5, le=1800)
    authorized_targets: list[str] = Field(default_factory=list)
    password_hash: str = ""
    base_dir: Path = Field(default_factory=Path.cwd)

    @field_validator("log_level")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        upper = value.strip().upper()
        if upper not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            return "INFO"
        return upper

    @field_validator("ai_provider", mode="before")
    @classmethod
    def _normalize_provider(cls, value: str) -> str:
        cleaned = (value or "gemini").strip().lower()
        if cleaned not in {"gemini", "groq", "openai", "anthropic"}:
            raise ValueError(f"Unsupported AI_PROVIDER '{value}'. Choose gemini, groq, openai, or anthropic.")
        return cleaned

    @field_validator("language", mode="before")
    @classmethod
    def _normalize_language(cls, value: str) -> str:
        cleaned = (value or "english").strip().lower()
        return cleaned if cleaned in {"english", "tanglish"} else "english"

    def active_api_key(self, provider: str | None = None) -> str:
        """Return the API key for the selected or specified provider."""
        target = (provider or self.ai_provider).lower()
        if target == "gemini":
            return self.gemini_api_key
        if target == "groq":
            return self.groq_api_key or self.openai_api_key
        if target == "openai":
            return self.openai_api_key
        if target == "anthropic":
            return self.anthropic_api_key
        return ""

    def has_active_api_key(self, provider: str | None = None) -> bool:
        """Check whether an API key is configured for the provider."""
        return bool(self.active_api_key(provider).strip())

    def safe_summary(self) -> dict[str, str]:
        """Return a credential-safe configuration summary for display."""
        return {
            "AI Provider": self.ai_provider,
            "AI Model": self.ai_model,
            "Gemini API Key": mask_secret(self.gemini_api_key),
            "Groq API Key": mask_secret(self.groq_api_key),
            "OpenAI API Key": mask_secret(self.openai_api_key),
            "Anthropic API Key": mask_secret(self.anthropic_api_key),
            "Language": self.language,
            "Log Level": self.log_level,
            "File Logging": "Enabled" if self.save_logs else "Disabled (no terminal log file)",
            "Session History": "SQLite" if self.save_history else "In-Memory Only (no DB saved)",
            "Database Path": ":memory:" if not self.save_history else str(self.db_path),
            "Reports Directory": str(self.reports_dir),
            "Logs Directory": str(self.logs_dir) if self.save_logs else "Disabled",
            "Default Timeout (s)": str(self.default_timeout),
            "Max Output (bytes)": str(self.max_output_bytes),
            "Terminal Password Lock": "Enabled" if self.password_hash else "Disabled",
            "CTF Mode": "Active" if self.ctf_mode else "Standard",
            "Pre-authorized Targets": ", ".join(self.authorized_targets) if self.authorized_targets else "Prompt on demand",
        }

    def ensure_directories(self) -> None:
        """Create required runtime directories if they do not exist."""
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        if self.save_logs:
            self.logs_dir.mkdir(parents=True, exist_ok=True)
        if self.save_history and self.db_path.parent and str(self.db_path.parent) not in {".", ""}:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)


def _find_dotenv_file(root: Path, explicit_path: Path | None) -> Path | None:
    """Locate .env in explicit path, cwd, ~/.config/alpha-hunter, or repo root."""
    if explicit_path is not None:
        return explicit_path if explicit_path.exists() else None
    candidates = [
        root / ".env",
        Path.home() / ".config" / "alpha-hunter" / ".env",
        Path(__file__).resolve().parent.parent / ".env",
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None


def save_env_settings(env_path: Path, updates: dict[str, str]) -> Path:
    """Safely write or update key=value entries in a local .env file (0600 on POSIX)."""
    existing_lines: list[str] = []
    if env_path.exists():
        existing_lines = env_path.read_text(encoding="utf-8", errors="ignore").splitlines()

    remaining = dict(updates)
    new_lines: list[str] = []
    for line in existing_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            new_lines.append(line)
            continue
        k = line.split("=", 1)[0].strip()
        if k in remaining:
            val = remaining.pop(k)
            new_lines.append(f"{k}={val}")
        else:
            new_lines.append(line)

    for k, val in remaining.items():
        new_lines.append(f"{k}={val}")

    env_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    if os.name != "nt":
        try:
            os.chmod(env_path, 0o600)
        except OSError:
            pass

    for k, val in updates.items():
        os.environ[k] = val
    return env_path


def load_config(env_path: Path | None = None, base_dir: Path | None = None) -> AppConfig:
    """Load and validate configuration from .env and environment variables."""
    root = base_dir or Path.cwd()
    dotenv_file = _find_dotenv_file(root, env_path)
    if dotenv_file is not None:
        load_dotenv(dotenv_path=dotenv_file, override=False)

    provider = os.getenv("AI_PROVIDER", "gemini").strip().lower() or "gemini"
    raw_model = os.getenv("AI_MODEL", "").strip()
    model = raw_model or DEFAULT_MODELS.get(provider, "gemini-3.5-flash-lite")

    raw_targets = os.getenv("ALPHA_HUNTER_AUTHORIZED_TARGETS", "").strip()
    targets = [t.strip() for t in raw_targets.split(",") if t.strip()] if raw_targets else []

    def _resolve_path(env_val: str, default_rel: str) -> Path:
        p = Path(env_val.strip() or default_rel)
        return p if p.is_absolute() else (root / p)

    def _env_bool(name: str, default: bool) -> bool:
        raw = os.getenv(name, "").strip().lower()
        if not raw:
            return default
        return raw in {"1", "true", "yes", "on"}

    cfg = AppConfig(
        ai_provider=provider,  # type: ignore[arg-type]
        ai_model=model,
        gemini_api_key=os.getenv("GEMINI_API_KEY", "").strip(),
        groq_api_key=os.getenv("GROQ_API_KEY", "").strip(),
        openai_api_key=os.getenv("OPENAI_API_KEY", "").strip(),
        openai_base_url=os.getenv("OPENAI_BASE_URL", "").strip(),
        anthropic_api_key=os.getenv("ANTHROPIC_API_KEY", "").strip(),
        log_level=os.getenv("LOG_LEVEL", "INFO"),
        save_logs=_env_bool("ALPHA_HUNTER_SAVE_LOGS", False),
        save_history=_env_bool("ALPHA_HUNTER_SAVE_HISTORY", True),
        ctf_mode=_env_bool("ALPHA_HUNTER_CTF_MODE", False),
        db_path=_resolve_path(os.getenv("ALPHA_HUNTER_DB", ""), "alpha_hunter.db"),
        reports_dir=_resolve_path(os.getenv("ALPHA_HUNTER_REPORTS_DIR", ""), "reports"),
        logs_dir=_resolve_path(os.getenv("ALPHA_HUNTER_LOGS_DIR", ""), "logs"),
        language=os.getenv("ALPHA_HUNTER_LANGUAGE", "english"),  # type: ignore[arg-type]
        max_output_bytes=int(os.getenv("ALPHA_HUNTER_MAX_OUTPUT_BYTES", "65536")),
        default_timeout=int(os.getenv("ALPHA_HUNTER_DEFAULT_TIMEOUT", "120")),
        authorized_targets=targets,
        password_hash=os.getenv("ALPHA_HUNTER_PASSWORD_HASH", "").strip(),
        base_dir=root,
    )
    cfg.ensure_directories()
    return cfg


def setup_logging(config: AppConfig) -> logging.Logger:
    """Configure logging (disabled on disk unless save_logs=True) with credential redaction."""
    config.ensure_directories()
    logger = logging.getLogger("alpha_hunter")
    logger.setLevel(getattr(logging, config.log_level, logging.INFO))
    logger.handlers.clear()

    if not config.save_logs:
        logger.addHandler(logging.NullHandler())
        logger.propagate = False
        return logger

    log_file = config.logs_dir / "alpha_hunter.log"
    handler = logging.FileHandler(log_file, encoding="utf-8")
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    handler.setFormatter(formatter)
    handler.addFilter(
        SecretRedactingFilter(
            [config.gemini_api_key, config.groq_api_key, config.openai_api_key, config.anthropic_api_key]
        )
    )
    logger.addHandler(handler)
    logger.propagate = False
    return logger


def detect_kali_linux() -> dict[str, str | bool]:
    """Detect whether the runtime host is Kali Linux and gather OS metadata."""
    system = platform.system()
    release_file = Path("/etc/os-release")
    is_kali = False
    pretty_name = f"{system} {platform.release()}"

    if system == "Linux" and release_file.exists():
        try:
            content = release_file.read_text(encoding="utf-8", errors="ignore")
            kv: dict[str, str] = {}
            for line in content.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k.strip()] = v.strip().strip('"')
            os_id = kv.get("ID", "").lower()
            id_like = kv.get("ID_LIKE", "").lower()
            pretty_name = kv.get("PRETTY_NAME", pretty_name)
            is_kali = os_id == "kali" or "kali" in pretty_name.lower() or "kali" in id_like
        except OSError:
            pass

    return {
        "is_kali": is_kali,
        "system": system,
        "pretty_name": pretty_name,
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "is_root": (os.geteuid() == 0) if hasattr(os, "geteuid") else False,
    }
