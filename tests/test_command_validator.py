"""Tests for strict command validation, tool allowlist, and policy enforcement."""

from __future__ import annotations

from core.command_validator import CommandValidator
from core.scope_manager import ScopeManager


def test_blocks_shells_and_unlisted_binaries() -> None:
    scope = ScopeManager(pre_authorized=["192.168.1.10"])
    validator = CommandValidator(scope)

    for forbidden in ("bash", "sh", "cmd", "powershell", "python3", "rm"):
        res = validator.validate(forbidden, ["-c", "id"], target="192.168.1.10", require_installed=False)
        assert res.valid is False
        assert "allowlist" in res.reason


def test_blocks_shell_chaining_and_metacharacters() -> None:
    scope = ScopeManager(pre_authorized=["192.168.1.10"])
    validator = CommandValidator(scope)

    for bad_arg in ("192.168.1.10;whoami", "192.168.1.10&&id", "`id`", "$(uname)", "a|b"):
        res = validator.validate("nmap", ["-sV", bad_arg], target="192.168.1.10", require_installed=False)
        assert res.valid is False
        assert "Forbidden shell metacharacter" in res.reason


def test_blocks_dangerous_tool_flags() -> None:
    scope = ScopeManager(pre_authorized=["192.168.1.10", "sample.log"])
    validator = CommandValidator(scope)

    res_nmap = validator.validate("nmap", ["--interactive", "192.168.1.10"], target="192.168.1.10", require_installed=False)
    assert res_nmap.valid is False

    res_nmap_script = validator.validate("nmap", ["--script=exploit", "192.168.1.10"], target="192.168.1.10", require_installed=False)
    assert res_nmap_script.valid is False

    res_nc = validator.validate("nc", ["-e", "/bin/sh", "192.168.1.10", "80"], target="192.168.1.10", require_installed=False)
    assert res_nc.valid is False

    res_awk = validator.validate("awk", ["{system(\"id\")}", "sample.log"], target="sample.log", require_installed=False)
    assert res_awk.valid is False


def test_enforces_scope_on_valid_tool() -> None:
    scope = ScopeManager(pre_authorized=["192.168.1.10"])
    validator = CommandValidator(scope)

    ok_res = validator.validate("nmap", ["-sV", "192.168.1.10"], target="192.168.1.10", require_installed=False)
    assert ok_res.valid is True

    bad_res = validator.validate("nmap", ["-sV", "10.10.10.10"], target="10.10.10.10", require_installed=False)
    assert bad_res.valid is False
    assert "Scope violation" in bad_res.reason
