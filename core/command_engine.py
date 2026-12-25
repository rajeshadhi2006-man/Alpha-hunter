"""Controlled CLI execution engine using subprocess with shell=False."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

from core.command_validator import CommandValidator, ValidationResult

logger = logging.getLogger("alpha_hunter.command_engine")


@dataclass
class ExecutionResult:
    """Structured result from executing a validated security tool."""

    tool_name: str
    command: list[str]
    target: str | None
    executed: bool
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    cancelled: bool
    truncated: bool
    duration_ms: int
    error_message: str = ""
    install_hint: str = ""


def _posix_resource_limiter():
    """Apply conservative CPU and memory limits on POSIX (Kali Linux) child processes."""
    try:
        import resource

        # 2 GB virtual address space cap and 300s CPU cap
        mem_limit = 2 * 1024 * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (mem_limit, mem_limit))
        resource.setrlimit(resource.RLIMIT_CPU, (300, 300))
    except Exception:
        # Never crash if OS/container disallows rlimit changes
        pass


class CommandExecutionEngine:
    """Executes validated commands safely with timeouts, output caps, and cancellation."""

    def __init__(
        self,
        validator: CommandValidator,
        default_timeout: int = 120,
        max_output_bytes: int = 65536,
    ) -> None:
        self.validator = validator
        self.default_timeout = default_timeout
        self.max_output_bytes = max_output_bytes

    def _cap_output(self, text: str) -> tuple[str, bool]:
        encoded = (text or "").encode("utf-8", errors="replace")
        if len(encoded) <= self.max_output_bytes:
            return text, False
        sliced = encoded[: self.max_output_bytes].decode("utf-8", errors="replace")
        return f"{sliced}\n\n[OUTPUT TRUNCATED AT {self.max_output_bytes} BYTES]", True

    def execute(
        self,
        tool_name: str,
        arguments: list[str],
        target: str | None = None,
        timeout: int | None = None,
        cancel_event: threading.Event | None = None,
        approved: bool = False,
    ) -> ExecutionResult:
        """Validate and execute a tool command strictly with shell=False."""
        if not approved:
            return ExecutionResult(
                tool_name=tool_name,
                command=[tool_name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message="Execution blocked: explicit user approval is required.",
            )

        if hasattr(os, "geteuid") and os.geteuid() == 0:
            logger.warning("Running ALPHA HUNTER as root; least privilege is recommended.")

        validation: ValidationResult = self.validator.validate(
            tool_name=tool_name,
            arguments=arguments,
            target=target,
            require_installed=True,
        )
        if not validation.valid:
            logger.warning("Command rejected by validator: %s", validation.reason)
            return ExecutionResult(
                tool_name=tool_name,
                command=[tool_name, *arguments],
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr="",
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=0,
                error_message=validation.reason,
                install_hint=validation.install_hint,
            )

        effective_timeout = timeout or self.default_timeout
        argv = validation.normalized_argv
        start = time.monotonic()

        logger.info("Executing tool=%s target=%s timeout=%ss", tool_name, target, effective_timeout)
        popen_kwargs: dict = {
            "shell": False,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
        }
        if sys.platform != "win32":
            popen_kwargs["preexec_fn"] = _posix_resource_limiter

        try:
            proc = subprocess.Popen(argv, **popen_kwargs)
        except OSError as exc:
            return ExecutionResult(
                tool_name=tool_name,
                command=argv,
                target=target,
                executed=False,
                exit_code=None,
                stdout="",
                stderr=str(exc),
                timed_out=False,
                cancelled=False,
                truncated=False,
                duration_ms=int((time.monotonic() - start) * 1000),
                error_message=f"Failed to start process: {exc}",
            )

        cancelled = False
        timed_out = False
        stdout_raw = ""
        stderr_raw = ""

        try:
            deadline = start + effective_timeout
            while proc.poll() is None:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    proc.terminate()
                    break
                if time.monotonic() > deadline:
                    timed_out = True
                    proc.kill()
                    break
                time.sleep(0.05)

            stdout_raw, stderr_raw = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout_raw, stderr_raw = proc.communicate()
            timed_out = True
        except KeyboardInterrupt:
            cancelled = True
            proc.terminate()
            stdout_raw, stderr_raw = proc.communicate()

        duration_ms = int((time.monotonic() - start) * 1000)
        stdout_capped, trunc_out = self._cap_output(stdout_raw)
        stderr_capped, trunc_err = self._cap_output(stderr_raw)

        logger.info(
            "Completed tool=%s exit=%s duration_ms=%s timed_out=%s cancelled=%s",
            tool_name,
            proc.returncode,
            duration_ms,
            timed_out,
            cancelled,
        )

        return ExecutionResult(
            tool_name=tool_name,
            command=argv,
            target=target,
            executed=not cancelled,
            exit_code=proc.returncode,
            stdout=stdout_capped,
            stderr=stderr_capped,
            timed_out=timed_out,
            cancelled=cancelled,
            truncated=trunc_out or trunc_err,
            duration_ms=duration_ms,
            error_message="Command timed out." if timed_out else ("Command cancelled." if cancelled else ""),
        )
