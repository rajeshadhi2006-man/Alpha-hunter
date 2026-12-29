"""Local terminal password authentication using PBKDF2-HMAC-SHA256."""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
from typing import Callable

from rich.console import Console
from rich.panel import Panel

from core.config import AppConfig, save_env_settings
from ui.display import print_error, print_info
from ui.prompts import TerminalPrompter

PBKDF2_ITERATIONS = 260_000
HASH_PREFIX = "pbkdf2_sha256"
logger = logging.getLogger("alpha_hunter.auth")


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Hash a terminal login password with a random 16-byte salt using PBKDF2-SHA256."""
    if not password or len(password) < 4:
        raise ValueError("Password must be at least 4 characters long.")
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"{HASH_PREFIX}${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a candidate password against a stored PBKDF2 hash in constant time."""
    if not password or not stored_hash:
        return False
    parts = stored_hash.strip().split("$")
    if len(parts) != 4 or parts[0] != HASH_PREFIX:
        return False
    try:
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected = bytes.fromhex(parts[3])
    except ValueError:
        return False
    if iterations < 10_000 or not salt or not expected:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate, expected)


def require_terminal_login(
    config: AppConfig,
    console: Console,
    secret_input_fn: Callable[[str], str] | None = None,
    max_attempts: int = 3,
) -> bool:
    """Enforce password login when ALPHA_HUNTER_PASSWORD_HASH is configured."""
    if not config.password_hash:
        return True

    console.print(
        Panel(
            "ALPHA HUNTER terminal access is locked.\nEnter your password to start.",
            title="[bold cyan]Terminal Authentication Required[/bold cyan]",
            border_style="cyan",
        )
    )
    prompter = TerminalPrompter(console) if secret_input_fn is None else None

    for attempt in range(1, max_attempts + 1):
        try:
            entered = (
                secret_input_fn("ALPHA HUNTER Password > ")
                if secret_input_fn is not None
                else prompter.ask_secret("ALPHA HUNTER Password > ")  # type: ignore[union-attr]
            )
        except (EOFError, KeyboardInterrupt):
            print_error(console, "Authentication Cancelled", "Login aborted.")
            return False

        if verify_password(entered, config.password_hash):
            logger.info("Terminal authentication succeeded.")
            return True

        remaining = max_attempts - attempt
        logger.warning("Failed terminal login attempt (%d/%d).", attempt, max_attempts)
        if remaining > 0:
            print_error(console, "Invalid Password", f"Incorrect password. {remaining} attempt(s) remaining.")

    print_error(console, "Access Denied", "Maximum password attempts exceeded.")
    return False


def configure_password_interactive(
    config: AppConfig,
    console: Console,
    prompter: TerminalPrompter,
    disable: bool = False,
) -> bool:
    """Set, update, or disable the terminal startup password in .env."""
    env_target = config.base_dir / ".env"

    if disable:
        save_env_settings(env_target, {"ALPHA_HUNTER_PASSWORD_HASH": ""})
        config.password_hash = ""
        print_info(console, "Password Lock Disabled", f"Removed startup password lock from {env_target}.")
        return True

    try:
        pw1 = prompter.ask_secret("Enter new ALPHA HUNTER password (min 4 chars, hidden) > ")
        pw2 = prompter.ask_secret("Confirm new password (hidden) > ")
    except (EOFError, KeyboardInterrupt):
        print_error(console, "Cancelled", "Password setup cancelled.")
        return False

    if pw1 != pw2:
        print_error(console, "Mismatch", "Passwords did not match. No changes saved.")
        return False

    try:
        hashed = hash_password(pw1)
    except ValueError as exc:
        print_error(console, "Invalid Password", str(exc))
        return False

    save_env_settings(env_target, {"ALPHA_HUNTER_PASSWORD_HASH": hashed})
    config.password_hash = hashed
    print_info(
        console,
        "Password Lock Enabled",
        f"Terminal startup password saved securely (PBKDF2-SHA256) to {env_target}.",
    )
    return True
