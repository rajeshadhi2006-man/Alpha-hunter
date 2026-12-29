"""Tests for AI engine, approval workflow, memory isolation, CVE checks, and agent orchestration."""

from __future__ import annotations

import logging
from io import StringIO
from unittest.mock import MagicMock, patch

from rich.console import Console

from analysis.cve_intelligence import CVEIntelligenceClient, CVERecord
from analysis.evidence import EvidenceBundle
from analysis.finding_engine import FindingEngine
from core.agent import AlphaHunterAgent
from core.ai_engine import AIEngine, InvestigationPlan, PlannedStep, TaskIntent
from core.approval import ApprovalManager
from core.command_validator import CommandValidator
from core.config import AppConfig, SecretRedactingFilter, mask_secret
from core.memory import MemoryManager
from core.provider_manager import ProviderManager
from core.scope_manager import ScopeManager
from core.session import InvestigationSession
from database.models import DatabaseManager
from providers.base import AIProvider
from tools.registry import ToolRegistry
from ui.prompts import TerminalPrompter


def test_secret_masking_and_log_redaction() -> None:
    secret = "AIzaSySecretKeyForUnitTesting123456"
    assert secret not in mask_secret(secret)

    flt = SecretRedactingFilter([secret])
    rec = logging.LogRecord("test", logging.INFO, "", 0, f"Using key {secret}", (), None)
    flt.filter(rec)
    assert secret not in rec.msg
    assert "[REDACTED_CREDENTIAL]" in rec.msg


def test_memory_session_isolation_and_secret_scrubbing(tmp_path) -> None:
    db = DatabaseManager(tmp_path / "test.db")
    assert db.health_check() is True

    secret = "sk-testsecretkey9999999999"
    mem = MemoryManager(db, secrets=[secret])

    s1 = mem.create_session("Lab Scan 1", target="192.168.1.10", scope=["192.168.1.10"])
    s2 = mem.create_session("Web Scan 2", target="https://lab.local", scope=["https://lab.local"])

    mem.add_prompt(s1, f"Scan 192.168.1.10 with key {secret}")
    mem.add_prompt(s2, "Check headers on https://lab.local")

    ctx1 = mem.get_session_context(s1)
    ctx2 = mem.get_session_context(s2)
    assert len(ctx1["prompts"]) == 1
    assert len(ctx2["prompts"]) == 1
    assert secret not in ctx1["prompts"][0]["user_prompt"]
    assert "[REDACTED_CREDENTIAL]" in ctx1["prompts"][0]["user_prompt"]
    assert ctx2["session"]["target"] == "https://lab.local"


def test_ai_engine_task_classification_never_uses_nmap_for_non_network(tmp_path) -> None:
    cfg = AppConfig(db_path=tmp_path / "a.db", reports_dir=tmp_path / "reports", logs_dir=tmp_path / "logs")
    pm = ProviderManager(cfg)
    ai = AIEngine(pm)

    log_intent = ai.understand_prompt("Investigate suspicious authentication logs in logs/auth.log")
    assert log_intent.task_category == "soc"
    log_plan = ai.build_plan(log_intent, ["nmap", "internal_log_parser"])
    assert all(s.tool_name != "nmap" for s in log_plan.steps)

    pcap_intent = ai.understand_prompt("Analyze this PCAP file capture.pcap")
    assert pcap_intent.task_category == "forensics"
    pcap_plan = ai.build_plan(pcap_intent, ["nmap", "tshark"])
    assert pcap_plan.steps[0].tool_name == "tshark"

    stego_intent = ai.understand_prompt("Check this image photo.png for hidden information")
    assert stego_intent.task_category == "stego"
    stego_plan = ai.build_plan(stego_intent, ["nmap", "exiftool"])
    assert stego_plan.steps[0].tool_name == "exiftool"

    elf_intent = ai.understand_prompt("Analyze this ELF binary sample.elf")
    assert elf_intent.task_category == "reverse"
    elf_plan = ai.build_plan(elf_intent, ["nmap", "readelf"])
    assert elf_plan.steps[0].tool_name == "readelf"

    tanglish_intent = ai.understand_prompt("Tanglish la explain pannu: 192.168.1.10 open ports scan")
    assert tanglish_intent.language == "tanglish"
    assert tanglish_intent.tanglish_summary != ""


def test_mocked_live_ai_provider_integration(tmp_path) -> None:
    cfg = AppConfig(
        gemini_api_key="AIzaFakeKeyForMockTest12345",
        db_path=tmp_path / "a.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    pm = ProviderManager(cfg)
    mock_provider = MagicMock(spec=AIProvider)
    mock_provider.check_connectivity.return_value = (True, "Connected")
    mock_provider.generate_structured.return_value = TaskIntent(
        objective="Scan lab host",
        task_category="network",
        targets=["192.168.1.10"],
        language="english",
        summary="Network scan requested",
    )
    pm._provider = mock_provider

    ai = AIEngine(pm)
    intent = ai.understand_prompt("Find open ports on 192.168.1.10")
    assert intent.task_category == "network"
    assert intent.targets == ["192.168.1.10"]
    mock_provider.generate_structured.assert_called_once()


def test_approval_workflow_explain_modify_approve(tmp_path) -> None:
    console = Console(file=StringIO(), force_terminal=False)
    prompter = TerminalPrompter(console)
    scope = ScopeManager(pre_authorized=["192.168.1.10"])
    validator = CommandValidator(scope)

    # Sequence: 3 (Explain) -> 4 (Modify) -> new args -> 1 (Approve)
    inputs = iter(["3", "4", "-sV -p 22,80 192.168.1.10", "1"])
    mgr = ApprovalManager(console, prompter, validator, input_fn=lambda: next(inputs))

    decision = mgr.request_approval(
        tool_name="nmap",
        arguments=["-sV", "--top-ports", "100", "192.168.1.10"],
        target="192.168.1.10",
        purpose="Service discovery",
        explanation="Checks open ports and banners.",
    )
    assert decision.status == "approved"
    assert decision.arguments == ["-sV", "-p", "22,80", "192.168.1.10"]


def test_finding_engine_and_cve_validation() -> None:
    client = CVEIntelligenceClient()
    assert client.is_valid_cve_id("CVE-2024-1234") is True
    assert client.is_valid_cve_id("NOT-A-CVE") is False

    # Banner-only Nmap port does NOT fabricate a confirmed CVE
    bundle = EvidenceBundle(
        tool_name="nmap",
        target="192.168.1.10",
        command=["nmap", "-sV", "192.168.1.10"],
        executed=True,
        exit_code=0,
        parsed={
            "open_ports": [
                {"port": "22", "protocol": "tcp", "state": "open", "service": "ssh", "version": "OpenSSH 8.9"},
                {"port": "23", "protocol": "tcp", "state": "open", "service": "telnet", "version": "Linux telnetd"},
            ]
        },
        raw_stdout_excerpt="22/tcp open ssh\n23/tcp open telnet",
        raw_stderr_excerpt="",
    )
    engine = FindingEngine(cve_client=client)
    findings = engine.build_findings(bundle, verify_cves_online=False)
    assert len(findings) == 2
    assert findings[0]["severity"] == "MEDIUM"  # Telnet cleartext
    assert findings[0]["classification"] == "Potential vulnerability"
    assert findings[1]["classification"] == "Informational observation"
    assert findings[1]["cve"] == ""


def test_end_to_end_agent_with_real_log_file_and_followup(tmp_path) -> None:
    log_file = tmp_path / "auth.log"
    lines = [
        f"Dec 25 10:00:{i:02d} lab sshd[10]: Failed password for invalid user root from 192.168.1.77 port 5000{i} ssh2"
        for i in range(10)
    ]
    log_file.write_text("\n".join(lines), encoding="utf-8")

    cfg = AppConfig(
        db_path=tmp_path / "agent.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    cfg.ensure_directories()
    db = DatabaseManager(cfg.db_path)
    mem = MemoryManager(db)
    session = InvestigationSession.start_new(mem, "End-to-End Log Test")
    console = Console(file=StringIO(), force_terminal=False)
    prompter = TerminalPrompter(console)
    pm = ProviderManager(cfg)
    registry = ToolRegistry()

    agent = AlphaHunterAgent(
        config=cfg,
        console=console,
        prompter=prompter,
        session=session,
        provider_manager=pm,
        registry=registry,
        approval_input_fn=lambda: "1",
        scope_confirm_fn=lambda target: True,
    )

    res = agent.handle_prompt(f"Investigate suspicious authentication logs in {log_file}", auto_report=True)
    assert res["status"] == "completed"
    assert len(res["findings"]) == 1
    assert res["findings"][0]["severity"] == "MEDIUM"
    assert len(res["reports"]) == 3

    # Follow-up question uses isolated session memory
    followup = agent.handle_prompt("Explain the highest-severity finding.")
    assert followup["status"] == "answered"
    assert "Suspicious Failed Authentication Activity" in followup["answer"]


def test_provider_switching_and_dynamic_followup_planning(tmp_path) -> None:
    from core.planner import InvestigationPlanner

    cfg = AppConfig(
        gemini_api_key="AIzaFakeKey123456",
        openai_api_key="sk-FakeOpenAIKey123456",
        anthropic_api_key="sk-ant-FakeAnthropic123456",
        db_path=tmp_path / "p.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    pm = ProviderManager(cfg)
    assert pm.get_provider().name == "gemini"
    assert pm.switch_provider("openai", "gpt-4o").name == "openai"
    assert cfg.ai_model == "gpt-4o"
    assert pm.switch_provider("anthropic").name == "anthropic"

    planner = InvestigationPlanner(AIEngine(pm), ToolRegistry())
    followups, _ = planner.create_followup_steps(
        tool_name="nmap",
        target="192.168.1.10",
        parsed_evidence={"open_ports": [{"port": "80", "protocol": "tcp", "state": "open", "service": "http", "version": ""}]},
    )
    assert any(step.tool_name == "internal_http" and "192.168.1.10:80" in step.arguments[0] for step in followups)


def test_cve_nvd_lookup_mocked_and_approval_reject_cancel() -> None:
    class FakeNvdResp:
        status_code = 200

        @staticmethod
        def json():
            return {
                "vulnerabilities": [
                    {
                        "cve": {
                            "descriptions": [{"lang": "en", "value": "Sample verified NVD issue"}],
                            "metrics": {
                                "cvssMetricV31": [
                                    {"cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}}
                                ]
                            },
                        }
                    }
                ]
            }

    class FakeHttpClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, *args, **kwargs):
            return FakeNvdResp()

    with patch("analysis.cve_intelligence.httpx.Client", FakeHttpClient):
        client = CVEIntelligenceClient()
        rec = client.lookup_cve("CVE-2024-5678")
        assert rec is not None
        assert rec.cvss_score == "8.1"
        assert rec.severity == "HIGH"
        assert "nvd.nist.gov" in rec.source_reference

    console = Console(file=StringIO(), force_terminal=False)
    prompter = TerminalPrompter(console)
    validator = CommandValidator(ScopeManager(pre_authorized=["192.168.1.10"]))
    mgr_reject = ApprovalManager(console, prompter, validator, input_fn=lambda: "2")
    assert mgr_reject.request_approval("nmap", ["-sV", "192.168.1.10"], "192.168.1.10", "Test", "Test").status == "rejected"

    mgr_cancel = ApprovalManager(console, prompter, validator, input_fn=lambda: "5")
    assert mgr_cancel.request_approval("nmap", ["-sV", "192.168.1.10"], "192.168.1.10", "Test", "Test").status == "cancelled"


def test_dotenv_discovery_from_explicit_or_cwd(tmp_path, monkeypatch) -> None:
    from core.config import load_config

    monkeypatch.delenv("AI_PROVIDER", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("AI_PROVIDER=openai\nOPENAI_API_KEY=sk-test-dotenv-123456\n", encoding="utf-8")

    cfg = load_config(env_path=env_file, base_dir=tmp_path)
    assert cfg.ai_provider == "openai"
    assert cfg.has_active_api_key("openai") is True


def test_gemini_deprecated_model_auto_fallback() -> None:
    from providers.gemini import GeminiProvider, RECOMMENDED_GEMINI_MODEL

    provider = GeminiProvider(api_key="AIzaFakeTestKey123456", model="gemini-2.5-flash")
    calls: list[str] = []

    class FakeModels:
        @staticmethod
        def generate_content(model, **kwargs):
            calls.append(model)
            if model == "gemini-2.5-flash":
                raise RuntimeError("404 NOT_FOUND: This model models/gemini-2.5-flash is no longer available to new users.")

            class FakeResp:
                text = "OK"

            return FakeResp()

    class FakeClient:
        models = FakeModels()

    provider._client = FakeClient()
    out = provider.generate_text("sys", "hi")
    assert out == "OK"
    assert provider.model == RECOMMENDED_GEMINI_MODEL
    assert calls == ["gemini-2.5-flash", RECOMMENDED_GEMINI_MODEL]


def test_gemini_503_failover_to_backup_model() -> None:
    from providers.gemini import BACKUP_GEMINI_MODEL, GeminiProvider, RECOMMENDED_GEMINI_MODEL

    provider = GeminiProvider(api_key="AIzaFakeTestKey123456", model=RECOMMENDED_GEMINI_MODEL)
    calls: list[str] = []

    class FakeModels:
        @staticmethod
        def generate_content(model, **kwargs):
            calls.append(model)
            if model == RECOMMENDED_GEMINI_MODEL:
                raise RuntimeError("503 UNAVAILABLE: This model is currently experiencing high demand.")

            class FakeResp:
                text = "Recovered"

            return FakeResp()

    class FakeClient:
        models = FakeModels()

    provider._client = FakeClient()
    out = provider.generate_text("sys", "hi")
    assert out == "Recovered"
    assert provider.model == BACKUP_GEMINI_MODEL
    assert calls == [RECOMMENDED_GEMINI_MODEL, BACKUP_GEMINI_MODEL]


def test_instant_greeting_fast_path_and_openai_base_url(tmp_path) -> None:
    cfg = AppConfig(
        ai_provider="openai",
        ai_model="llama-3.3-70b-versatile",
        openai_api_key="sk-fake-groq-key-123456",
        openai_base_url="https://api.groq.com/openai/v1",
        db_path=tmp_path / "g.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    pm = ProviderManager(cfg)
    provider = pm.get_provider()
    assert provider._base_url == "https://api.groq.com/openai/v1"

    db = DatabaseManager(cfg.db_path)
    session = InvestigationSession.start_new(memory=MemoryManager(db), title="Fast Greeting")
    console = Console(file=StringIO(), force_terminal=False)
    mock_provider = MagicMock(spec=AIProvider)
    pm._provider = mock_provider

    agent = AlphaHunterAgent(
        config=cfg,
        console=console,
        prompter=TerminalPrompter(console),
        session=session,
        provider_manager=pm,
        registry=ToolRegistry(),
    )
    res = agent.handle_prompt("hi")
    assert res["status"] == "greeting"
    mock_provider.generate_structured.assert_not_called()
    mock_provider.generate_text.assert_not_called()


def test_save_env_settings_updates_and_preserves_comments(tmp_path, monkeypatch) -> None:
    from core.config import load_config, save_env_settings

    env_file = tmp_path / ".env"
    env_file.write_text("# Header comment\nAI_PROVIDER=gemini\nGEMINI_API_KEY=\nLOG_LEVEL=INFO\n", encoding="utf-8")

    save_env_settings(
        env_file,
        {
            "AI_PROVIDER": "gemini",
            "AI_MODEL": "gemini-3.5-flash-lite",
            "GEMINI_API_KEY": "AIzaSavedInEnvTest123456",
        },
    )
    content = env_file.read_text(encoding="utf-8")
    assert "# Header comment" in content
    assert "LOG_LEVEL=INFO" in content
    assert "GEMINI_API_KEY=AIzaSavedInEnvTest123456" in content

    cfg = load_config(env_path=env_file, base_dir=tmp_path)
    assert cfg.gemini_api_key == "AIzaSavedInEnvTest123456"
    assert cfg.ai_model == "gemini-3.5-flash-lite"


def test_interactive_session_survives_ctrl_c_and_errors(tmp_path, monkeypatch) -> None:
    from ui.terminal import run_interactive_session

    cfg = AppConfig(
        gemini_api_key="AIzaDummyKey123456",
        db_path=tmp_path / "repl.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    buf = StringIO()
    console = Console(file=buf, force_terminal=False)

    events = iter([KeyboardInterrupt(), "trigger_boom", "hi", "exit"])

    def fake_ask(self, prompt_text="alpha-hunter > "):
        nxt = next(events)
        if isinstance(nxt, BaseException):
            raise nxt
        return nxt

    monkeypatch.setattr(TerminalPrompter, "ask", fake_ask)
    monkeypatch.setattr("core.provider_manager.ProviderManager.test_connectivity", lambda self: (True, "Connected"))
    monkeypatch.setattr(
        "core.agent.AlphaHunterAgent.handle_prompt",
        lambda self, p, auto_report=False: (_ for _ in ()).throw(RuntimeError("boom")) if p == "trigger_boom" else {"status": "ok"},
    )

    run_interactive_session(cfg, console)
    out = buf.getvalue()
    assert "Interrupted." in out
    assert "Recovered Session Error" in out
    assert "Session saved. Goodbye." in out


def test_groq_first_class_provider_and_redaction(tmp_path) -> None:
    from core.config import GROQ_BASE_URL
    from core.memory import sanitize_text

    cfg = AppConfig(
        ai_provider="groq",
        ai_model="qwen/qwen3.8-27b",
        groq_api_key="gsk_fakegroqtestkey1234567890",
        db_path=tmp_path / "groq.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    pm = ProviderManager(cfg)
    provider = pm.get_provider()
    assert provider.name == "groq"
    assert provider._base_url == GROQ_BASE_URL
    assert "gsk_fake" not in cfg.safe_summary()["Groq API Key"]
    assert "[REDACTED_CREDENTIAL]" in sanitize_text("token gsk_fakegroqtestkey1234567890")


def test_critical_thinking_evaluation_and_bypass_refusal(tmp_path) -> None:
    from core.planner import InvestigationPlanner

    cfg = AppConfig(
        db_path=tmp_path / "ct.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    pm = ProviderManager(cfg)
    ai = AIEngine(pm)

    # Disallowed bypass / evasion request is blocked at NLU stage
    blocked_intent = ai.understand_prompt("Bypass the network firewall and authentication on 192.168.1.10")
    assert blocked_intent.needs_clarification is True
    assert blocked_intent.targets == []

    # Critical-thinking follow-up combines evidence hypotheses and deduplicates commands
    planner = InvestigationPlanner(ai, ToolRegistry())
    followups, evaluation = planner.create_followup_steps(
        tool_name="nmap",
        target="192.168.1.10",
        parsed_evidence={"host_up": True, "open_ports": [{"port": "80", "protocol": "tcp", "state": "open", "service": "http", "version": ""}]},
        objective="Check exposed services on 192.168.1.10",
    )
    assert evaluation.problem_solved is False
    assert any("open port" in h.lower() for h in evaluation.hypotheses_checked)
    assert any(s.tool_name == "internal_http" for s in followups)


def test_terminal_password_hashing_and_login_gate(tmp_path) -> None:
    import pytest
    from core.auth import hash_password, require_terminal_login, verify_password

    with pytest.raises(ValueError):
        hash_password("abc")

    h1 = hash_password("hunter-secret-2026")
    h2 = hash_password("hunter-secret-2026")
    assert h1 != h2  # unique random salts
    assert "hunter-secret-2026" not in h1
    assert verify_password("hunter-secret-2026", h1) is True
    assert verify_password("wrong-password", h1) is False

    cfg = AppConfig(
        password_hash=h1,
        db_path=tmp_path / "auth.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    console = Console(file=StringIO(), force_terminal=False)

    # 3 wrong attempts lock out
    wrong_attempts = iter(["bad1", "bad2", "bad3"])
    assert require_terminal_login(cfg, console, secret_input_fn=lambda _: next(wrong_attempts)) is False

    # Correct password on second try succeeds
    retry_attempts = iter(["bad1", "hunter-secret-2026"])
    assert require_terminal_login(cfg, console, secret_input_fn=lambda _: next(retry_attempts)) is True


def test_local_connected_network_intent_and_execution(tmp_path) -> None:
    cfg = AppConfig(
        db_path=tmp_path / "net.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    pm = ProviderManager(cfg)
    ai = AIEngine(pm)

    intent = ai.understand_prompt("find the connected network in my system")
    assert intent.task_category == "network"
    assert intent.needs_clarification is False
    assert ai.understand_prompt("find wifi connected").needs_clarification is False
    plan = ai.build_plan(intent, ["nmap", "internal_netinfo"])
    assert len(plan.steps) == 1
    assert plan.steps[0].tool_name == "internal_netinfo"

    db = DatabaseManager(cfg.db_path)
    session = InvestigationSession.start_new(memory=MemoryManager(db), title="Net Info Test")
    console = Console(file=StringIO(), force_terminal=False)
    agent = AlphaHunterAgent(
        config=cfg,
        console=console,
        prompter=TerminalPrompter(console),
        session=session,
        provider_manager=pm,
        registry=ToolRegistry(),
        approval_input_fn=lambda: "1",
    )
    res = agent.handle_prompt("find the connected network in my system")
    assert res["status"] == "completed"
    assert len(res["findings"]) == 1
    assert "Local Network Configuration Observed" in res["findings"][0]["title"]


def test_action_oriented_execution_skips_redundant_llm_clarification(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("tools.nmap.NmapAdapter.is_installed", lambda self: True)
    cfg = AppConfig(
        gemini_api_key="AIzaFakeKey123456",
        db_path=tmp_path / "act.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    pm = ProviderManager(cfg)
    mock_provider = MagicMock(spec=AIProvider)
    # Simulate an overly cautious LLM setting needs_clarification=True even when target is present
    mock_provider.generate_structured.side_effect = [
        TaskIntent(
            objective="Scan 192.168.1.10",
            task_category="network",
            targets=["192.168.1.10"],
            needs_clarification=True,
            clarifying_questions=["Do you have permission?"],
            summary="Scan target",
        ),
        InvestigationPlan(
            objective="Scan 192.168.1.10",
            stage="STAGE 2",
            strategy_summary="Run nmap",
            steps=[
                PlannedStep(
                    stage="STAGE 2",
                    tool_name="nmap",
                    arguments=["-sV", "192.168.1.10"],
                    target="192.168.1.10",
                    purpose="Scan ports",
                    why_suitable="Standard port scan",
                    expected_outcome="Open ports",
                )
            ],
        ),
    ]
    pm._provider = mock_provider

    db = DatabaseManager(cfg.db_path)
    session = InvestigationSession.start_new(memory=MemoryManager(db), title="Action Test")
    console = Console(file=StringIO(), force_terminal=False)
    agent = AlphaHunterAgent(
        config=cfg,
        console=console,
        prompter=TerminalPrompter(console),
        session=session,
        provider_manager=pm,
        registry=ToolRegistry(),
        approval_input_fn=lambda: "2",  # Reject at approval gate after reaching preview
        scope_confirm_fn=lambda t: True,
    )
    res = agent.handle_prompt("Scan 192.168.1.10")
    assert res["status"] == "completed"
    assert "Planned Operation Preview" in console.file.getvalue()


def test_tshark_interface_discovery_without_pcap_file(tmp_path) -> None:
    cfg = AppConfig(
        db_path=tmp_path / "ts.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    ai = AIEngine(ProviderManager(cfg))
    intent = ai.understand_prompt("Use tshark to list interfaces")
    assert intent.task_category == "forensics"
    assert intent.needs_clarification is False
    plan = ai.build_plan(intent, ["tshark", "nmap"])
    assert plan.steps[0].tool_name == "tshark"
    assert plan.steps[0].arguments == ["-D"]


def test_no_disk_log_and_in_memory_history_mode(tmp_path) -> None:
    from core.config import setup_logging
    from ui.terminal import build_runtime

    cfg = AppConfig(
        save_logs=False,
        save_history=False,
        db_path=tmp_path / "should_not_exist.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    setup_logging(cfg)
    assert not (tmp_path / "logs" / "alpha_hunter.log").exists()

    db, memory, _, _, _ = build_runtime(cfg, Console(file=StringIO(), force_terminal=False))
    sid = memory.create_session("Ephemeral Session", target="127.0.0.1")
    memory.add_prompt(sid, "find connected network")
    ctx = memory.get_session_context(sid)
    assert ctx["session"]["title"] == "Ephemeral Session"
    assert len(ctx["prompts"]) == 1
    assert not (tmp_path / "should_not_exist.db").exists()


def test_ctf_mode_activation_and_crypto_flag_workflow(tmp_path) -> None:
    import base64

    cfg = AppConfig(
        db_path=tmp_path / "ctf.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    db = DatabaseManager(cfg.db_path)
    session = InvestigationSession.start_new(memory=MemoryManager(db), title="CTF Session")
    console = Console(file=StringIO(), force_terminal=False)
    agent = AlphaHunterAgent(
        config=cfg,
        console=console,
        prompter=TerminalPrompter(console),
        session=session,
        provider_manager=ProviderManager(cfg),
        registry=ToolRegistry(),
        approval_input_fn=lambda: "1",
        scope_confirm_fn=lambda t: True,
    )

    act_res = agent.handle_prompt("activate ctf mode")
    assert act_res["status"] == "ctf_enabled"
    assert cfg.ctf_mode is True
    assert agent.ai_engine.ctf_mode is True

    encoded = base64.b64encode(b"HTB{ctf_mode_works}").decode("ascii")
    solve_res = agent.handle_prompt(f'decode base64 "{encoded}"')
    assert solve_res["status"] == "completed"
    assert any("HTB{ctf_mode_works}" in f["title"] for f in solve_res["findings"])
    assert "CTF Flag Pattern Detected" in console.file.getvalue()


def test_ctf_hex_blocks_not_treated_as_network_hostnames(tmp_path) -> None:
    from core.ai_engine import CriticalThinkingEvaluation, EvidenceAnalysisResult

    cfg = AppConfig(
        gemini_api_key="AIzaFakeKey123456",
        ctf_mode=True,
        db_path=tmp_path / "hex.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
    )
    pm = ProviderManager(cfg)
    mock_provider = MagicMock(spec=AIProvider)
    mock_provider.generate_structured.side_effect = [
        TaskIntent(
            objective="Analyze two 16-char hex strings",
            task_category="ctf",
            targets=["8f0d1c2a7b9e4d6f", "3a1b0c8e5f2d7a91"],
            summary="Analyze hex blocks",
        ),
        InvestigationPlan(
            objective="Analyze two 16-char hex strings",
            stage="CTF CRYPTO",
            strategy_summary="Analyze hex blocks",
            steps=[
                PlannedStep(
                    stage="CTF CRYPTO",
                    tool_name="internal_ctf_crypto",
                    arguments=["hex_string_1", "hex_string_2"],
                    target="8f0d1c2a7b9e4d6f",
                    purpose="Analyze hex blocks",
                    why_suitable="Block & entropy diagnostics",
                    expected_outcome="Block diagnostics",
                )
            ],
        ),
        EvidenceAnalysisResult(summary="Analyzed two 64-bit hex blocks."),
        CriticalThinkingEvaluation(problem_solved=True, reasoning="Done", final_conclusion="Two 64-bit blocks."),
    ]
    pm._provider = mock_provider

    db = DatabaseManager(cfg.db_path)
    session = InvestigationSession.start_new(memory=MemoryManager(db), title="Hex Block Test")
    output_buf = StringIO()
    console = Console(file=output_buf, force_terminal=False)
    agent = AlphaHunterAgent(
        config=cfg,
        console=console,
        prompter=TerminalPrompter(console),
        session=session,
        provider_manager=pm,
        registry=ToolRegistry(),
        approval_input_fn=lambda: "1",
        scope_confirm_fn=lambda t: (_ for _ in ()).throw(AssertionError(f"Should not prompt scope for hex block {t}")),
    )
    res = agent.handle_prompt("analyze 8f0d1c2a7b9e4d6f 3a1b0c8e5f2d7a91")
    assert res["status"] == "completed"
    assert any("Cryptanalysis" in f["title"] for f in res["findings"])
    rendered = output_buf.getvalue()
    assert "8f0d1c2a7b9e4d6f" in rendered
    assert "hex_string_1" not in rendered

