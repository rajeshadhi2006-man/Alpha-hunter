"""Tests for Markdown, JSON, and HTML reporting and Typer CLI commands."""

from __future__ import annotations

import json

from typer.testing import CliRunner

import main
from core.memory import MemoryManager
from database.models import DatabaseManager
from reporting.html_report import generate_html_report
from reporting.json_report import generate_json_report
from reporting.markdown_report import generate_markdown_report


def _sample_context(tmp_path):
    db = DatabaseManager(tmp_path / "rep.db")
    mem = MemoryManager(db)
    sid = mem.create_session("Lab Assessment", target="192.168.1.10", scope=["192.168.1.10"])
    mem.add_prompt(sid, "Check security headers on 192.168.1.10")
    mem.record_execution(
        session_id=sid,
        tool_name="internal_http",
        command=["internal_http", "http://192.168.1.10"],
        target="http://192.168.1.10",
        approval_status="approved",
        exit_code=0,
        stdout='{"status_code": 200}',
        duration_ms=42,
    )
    mem.record_finding(
        sid,
        {
            "title": "Missing CSP Header <script>alert(1)</script>",
            "target_host": "192.168.1.10",
            "affected_service": "http",
            "port": "80/tcp",
            "evidence": "Missing headers: content-security-policy",
            "severity": "MEDIUM",
            "confidence": "High",
            "classification": "Confirmed vulnerability",
            "technical_explanation": "CSP header absent.",
            "potential_impact": "Weakened XSS defense.",
            "attack_surface": "http://192.168.1.10",
            "false_positive_notes": "None",
            "remediation": "Add Content-Security-Policy header.",
            "verification_steps": "Re-check HTTP response headers.",
            "source_reference": "Direct HTTP observation",
            "retrieved_at": "2026-12-25T00:00:00Z",
        },
    )
    return mem.get_session_context(sid)


def test_markdown_json_html_report_generation(tmp_path) -> None:
    ctx = _sample_context(tmp_path)

    md_file = generate_markdown_report(ctx, tmp_path / "out.md")
    json_file = generate_json_report(ctx, tmp_path / "out.json")
    html_file = generate_html_report(ctx, tmp_path / "out.html")

    md_text = md_file.read_text(encoding="utf-8")
    assert "## 1. Executive Summary" in md_text
    assert "## 13. Assessment Timestamp" in md_text
    assert "Missing CSP Header" in md_text

    json_data = json.loads(json_file.read_text(encoding="utf-8"))
    assert json_data["overall_risk"] == "MEDIUM"
    assert len(json_data["findings"]) == 1

    html_text = html_file.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text


def test_cli_config_and_history_commands(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ALPHA_HUNTER_DB", str(tmp_path / "cli.db"))
    monkeypatch.setenv("ALPHA_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("ALPHA_HUNTER_LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaSuperSecretCliTestKey9999")

    runner = CliRunner()
    res_cfg = runner.invoke(main.app, ["config"])
    assert res_cfg.exit_code == 0
    assert "AIzaSuperSecretCliTestKey9999" not in res_cfg.stdout
    assert "AIza" in res_cfg.stdout

    res_hist = runner.invoke(main.app, ["history", "--latest"])
    assert res_hist.exit_code == 0

    res_oneshot = runner.invoke(main.app, ["Find open ports on my lab machine"], input="n\n")
    assert res_oneshot.exit_code == 0
    assert "Clarification Needed" in res_oneshot.stdout


def test_cli_setup_command_saves_env(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("ALPHA_HUNTER_DB", str(tmp_path / "setup.db"))
    monkeypatch.setenv("ALPHA_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("ALPHA_HUNTER_LOGS_DIR", str(tmp_path / "logs"))

    runner = CliRunner()
    # Provider: gemini, Model: default, API key: secret (connectivity check mocked)
    with monkeypatch.context() as m:
        m.setattr("core.provider_manager.ProviderManager.test_connectivity", lambda self: (True, "Connected"))
        res = runner.invoke(main.app, ["setup"], input="gemini\n\nAIzaCliSetupKey123456\n")

    assert res.exit_code == 0
    assert "AIzaCliSetupKey123456" not in res.stdout
    assert "API Key Saved" in res.stdout
    assert "GEMINI_API_KEY=AIzaCliSetupKey123456" in (tmp_path / ".env").read_text(encoding="utf-8")


def test_ai_reply_renders_bright_blue_ansi() -> None:
    from io import StringIO
    from rich.console import Console
    from ui.display import print_ai_reply

    buf = StringIO()
    c = Console(file=buf, force_terminal=True, color_system="standard")
    print_ai_reply(c, "AI Guidance", "Sample blue AI response")
    out = buf.getvalue()
    assert "Sample blue AI response" in out
    assert "\x1b[94m" in out


def test_cli_set_password_and_login_enforcement(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ALPHA_HUNTER_PASSWORD_HASH", raising=False)
    monkeypatch.setenv("ALPHA_HUNTER_DB", str(tmp_path / "pw.db"))
    monkeypatch.setenv("ALPHA_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("ALPHA_HUNTER_LOGS_DIR", str(tmp_path / "logs"))

    runner = CliRunner()
    res_set = runner.invoke(main.app, ["set-password"], input="my-lab-pass\nmy-lab-pass\n")
    assert res_set.exit_code == 0
    assert "Password Lock Enabled" in res_set.stdout

    env_text = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "pbkdf2_sha256$" in env_text
    assert "my-lab-pass" not in env_text

    # Wrong passwords are denied
    res_bad = runner.invoke(main.app, ["config"], input="wrong1\nwrong2\nwrong3\n")
    assert res_bad.exit_code == 1
    assert "Access Denied" in res_bad.stdout

    # Correct password unlocks config
    res_ok = runner.invoke(main.app, ["config"], input="my-lab-pass\n")
    assert res_ok.exit_code == 0
    assert "Terminal Password Lock" in res_ok.stdout

    # Disable lock requires current password first via callback, then clears hash
    res_dis = runner.invoke(main.app, ["set-password", "--disable"], input="my-lab-pass\n")
    assert res_dis.exit_code == 0
    assert "Password Lock Disabled" in res_dis.stdout


def test_banner_hides_diagnostics_by_default_and_shows_in_doctor() -> None:
    from io import StringIO
    from rich.console import Console
    from ui.banner import StartupDiagnostics, render_banner

    diag = StartupDiagnostics(
        kali_detected=True,
        os_name="Kali GNU/Linux Rolling",
        python_version="3.12.10",
        ai_provider="groq",
        ai_model="qwen/qwen3.8-27b",
        ai_connected=True,
        ai_status_detail="Connected",
        tools_available=25,
        tools_total=29,
        database_ready=True,
        config_valid=True,
    )

    buf_default = StringIO()
    render_banner(Console(file=buf_default, force_terminal=False), diag)
    assert "System Diagnostics" not in buf_default.getvalue()
    assert "Think Like AI. Operate Like a Security Engineer." in buf_default.getvalue()
    assert "RAJESH S" in buf_default.getvalue()

    buf_doc = StringIO()
    render_banner(Console(file=buf_doc, force_terminal=False), diag, show_diagnostics=True)
    assert "System Diagnostics" in buf_doc.getvalue()


def test_cli_ctf_flag_sets_ctf_mode(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ALPHA_HUNTER_DB", str(tmp_path / "ctf_cli.db"))
    monkeypatch.setenv("ALPHA_HUNTER_REPORTS_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("ALPHA_HUNTER_LOGS_DIR", str(tmp_path / "logs"))

    runner = CliRunner()
    res = runner.invoke(main.app, ["--ctf", "config"])
    assert res.exit_code == 0
    assert "Active" in res.stdout

