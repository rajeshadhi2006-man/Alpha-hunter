"""Tests for target classification and authorization scope enforcement."""

from __future__ import annotations

import pytest

from core.scope_manager import ScopeManager


def test_ip_and_cidr_scope_matching() -> None:
    scope = ScopeManager(pre_authorized=["192.168.1.0/24"])
    ok, _ = scope.is_in_scope("192.168.1.10")
    assert ok is True

    outside, msg = scope.is_in_scope("10.0.0.5")
    assert outside is False
    assert "outside the authorized scope" in msg


def test_url_and_host_scope_matching() -> None:
    scope = ScopeManager(pre_authorized=["https://lab.internal:8443/app"])
    ok_url, _ = scope.is_in_scope("https://lab.internal/admin")
    ok_host, _ = scope.is_in_scope("lab.internal")
    bad_host, _ = scope.is_in_scope("evil.example.com")

    assert ok_url is True
    assert ok_host is True
    assert bad_host is False


def test_rejects_injection_characters_in_target() -> None:
    scope = ScopeManager()
    for bad in ("192.168.1.10; id", "127.0.0.1 && whoami", "http://a.test/$(id)", "host|nc"):
        with pytest.raises(ValueError):
            scope.add_target(bad)


def test_file_target_scope(tmp_path) -> None:
    sample = tmp_path / "auth.log"
    sample.write_text("Failed password for invalid user admin from 192.168.1.50", encoding="utf-8")

    scope = ScopeManager(pre_authorized=[str(sample)])
    ok, _ = scope.is_in_scope(str(sample))
    assert ok is True
