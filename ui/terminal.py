"""Interactive terminal loop and startup diagnostics controller."""

from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.table import Table

from core.agent import AlphaHunterAgent
from core.auth import configure_password_interactive
from core.config import DEFAULT_MODELS, AppConfig, detect_kali_linux, mask_secret, save_env_settings
from core.memory import MemoryManager
from core.provider_manager import ProviderManager
from core.session import InvestigationSession
from database.models import DatabaseManager
from providers.base import ProviderError
from tools.registry import ToolRegistry
from ui.banner import StartupDiagnostics, render_banner
from ui.display import print_error, print_info, print_key_value_table
from ui.prompts import TerminalPrompter

HELP_TEXT = """
Natural language examples:
  - Find open ports on my authorized lab server 192.168.1.10
  - Analyze the HTTP security headers of https://example.com
  - Investigate suspicious authentication logs in logs/auth.log
  - Analyze this PCAP file capture.pcap
  - Generate the final report

Built-in session shortcuts:
  /tools               List security tool availability
  /scope               Show authorized targets for this session
  /history             Show recent investigation sessions
  /report              Export Markdown, JSON, and HTML reports
  /language <en|ta>    Switch explanation language (english / tanglish)
  /provider <name>     Switch AI provider (gemini / groq / openai / anthropic)
  /ctf [on|off]        Activate or toggle specialized CTF mode
  /apikey              Configure or update your AI API key in .env
  /password            Set or update the terminal startup password
  /clear               Start a fresh investigation session
  /help                Show this help
  exit | quit          Exit ALPHA HUNTER
"""


def collect_diagnostics(
    config: AppConfig,
    db: DatabaseManager,
    provider_manager: ProviderManager,
    registry: ToolRegistry,
    check_remote_ai: bool = True,
) -> StartupDiagnostics:
    """Gather real system, AI, tool, and database diagnostics."""
    os_info = detect_kali_linux()
    if check_remote_ai and config.has_active_api_key():
        ai_ok, ai_detail = provider_manager.test_connectivity()
    elif config.has_active_api_key():
        ai_ok, ai_detail = True, "API key configured"
    else:
        ai_ok, ai_detail = False, "API key not set (heuristic fallback active)"

    avail_map = registry.availability_summary()
    avail_count = sum(1 for v in avail_map.values() if v["installed"])

    return StartupDiagnostics(
        kali_detected=bool(os_info["is_kali"]),
        os_name=str(os_info["pretty_name"]),
        python_version=str(os_info["python_version"]),
        ai_provider=config.ai_provider,
        ai_model=config.ai_model,
        ai_connected=ai_ok,
        ai_status_detail=ai_detail,
        tools_available=avail_count,
        tools_total=len(avail_map),
        database_ready=db.health_check(),
        config_valid=True,
        is_root=bool(os_info["is_root"]),
    )


def build_runtime(config: AppConfig, console: Console) -> tuple[
    DatabaseManager, MemoryManager, ProviderManager, ToolRegistry, TerminalPrompter
]:
    """Initialize core runtime components."""
    db_target = config.db_path if config.save_history else Path(":memory:")
    db = DatabaseManager(db_target)
    secrets = [config.gemini_api_key, config.groq_api_key, config.openai_api_key, config.anthropic_api_key]
    memory = MemoryManager(db, secrets=secrets)
    provider_manager = ProviderManager(config)
    registry = ToolRegistry()
    prompter = TerminalPrompter(console)
    return db, memory, provider_manager, registry, prompter


def configure_api_key_interactive(
    config: AppConfig,
    console: Console,
    prompter: TerminalPrompter,
    provider_manager: ProviderManager | None = None,
) -> bool:
    """Prompt the user in the terminal to save an API provider & key into .env."""
    provider = prompter.ask(f"AI provider [gemini/groq/openai/anthropic] ({config.ai_provider}) > ").strip().lower()
    if not provider:
        provider = config.ai_provider
    if provider not in {"gemini", "groq", "openai", "anthropic"}:
        print_error(console, "Unsupported Provider", "Choose gemini, groq, openai, or anthropic.")
        return False

    default_model = DEFAULT_MODELS[provider]
    model = prompter.ask(f"Model ({default_model}) > ").strip() or default_model
    base_url = ""
    if provider == "openai":
        base_url = prompter.ask("OpenAI-compatible base URL (leave blank for OpenAI, or Ollama URL) > ").strip()

    api_key = prompter.ask_secret(f"Enter {provider.upper()} API key (hidden) > ").strip()
    if not api_key:
        print_error(console, "No Key Entered", "API key was empty; .env was not modified.")
        return False

    key_env_name = {
        "gemini": "GEMINI_API_KEY",
        "groq": "GROQ_API_KEY",
        "openai": "OPENAI_API_KEY",
        "anthropic": "ANTHROPIC_API_KEY",
    }[provider]

    updates = {
        "AI_PROVIDER": provider,
        "AI_MODEL": model,
        key_env_name: api_key,
    }
    if provider == "openai":
        updates["OPENAI_BASE_URL"] = base_url

    env_target = config.base_dir / ".env"
    save_env_settings(env_target, updates)

    config.ai_provider = provider  # type: ignore[assignment]
    config.ai_model = model
    if provider == "gemini":
        config.gemini_api_key = api_key
    elif provider == "groq":
        config.groq_api_key = api_key
    elif provider == "openai":
        config.openai_api_key = api_key
        config.openai_base_url = base_url
    elif provider == "anthropic":
        config.anthropic_api_key = api_key

    if provider_manager is not None:
        provider_manager.switch_provider(provider, model)

    print_info(
        console,
        "API Key Saved",
        f"Saved to {env_target}\nProvider: {provider} | Model: {model}\nKey: {mask_secret(api_key)}",
    )
    return True


def run_interactive_session(config: AppConfig, console: Console) -> None:
    """Start the unified interactive ALPHA HUNTER terminal session."""
    db, memory, provider_manager, registry, prompter = build_runtime(config, console)
    if not config.has_active_api_key():
        ans = prompter.ask("No API key configured for active provider. Configure it now? [y/N] > ").strip().lower()
        if ans in {"y", "yes"}:
            configure_api_key_interactive(config, console, prompter, provider_manager)
    with console.status("[bold cyan]Initializing ALPHA HUNTER diagnostics...[/bold cyan]"):
        diag = collect_diagnostics(config, db, provider_manager, registry, check_remote_ai=True)
    render_banner(console, diag)

    session = InvestigationSession.start_new(
        memory=memory,
        title="Interactive Investigation",
        pre_authorized=config.authorized_targets,
    )
    agent = AlphaHunterAgent(
        config=config,
        console=console,
        prompter=prompter,
        session=session,
        provider_manager=provider_manager,
        registry=registry,
    )

    while True:
        prompt_label = "alpha-hunter [CTF] > " if config.ctf_mode else "alpha-hunter > "
        try:
            raw = prompter.ask(prompt_label).strip()
        except EOFError:
            console.print("\n[cyan]Exiting ALPHA HUNTER.[/cyan]")
            break
        except KeyboardInterrupt:
            console.print("\n[yellow]Interrupted. Type 'exit' or press Ctrl+D to quit.[/yellow]")
            continue

        if not raw:
            continue
        if raw.lower() in {"exit", "quit", "/exit", "/quit"}:
            console.print("[cyan]Session saved. Goodbye.[/cyan]")
            break

        try:
            if raw.lower() in {"/help", "help", "?"}:
                print_info(console, "ALPHA HUNTER Commands", HELP_TEXT.strip())
                continue
            if raw.lower() == "/scope":
                scope = session.scope.list_scope()
                print_info(console, "Authorized Scope", "\n".join(scope) if scope else "No targets authorized yet.")
                continue
            if raw.lower() == "/tools":
                _print_tools_table(console, registry)
                continue
            if raw.lower() == "/history":
                _print_history_table(console, memory)
                continue
            if raw.lower() == "/apikey":
                if configure_api_key_interactive(config, console, prompter, provider_manager):
                    with console.status("[bold cyan]Verifying AI connectivity...[/bold cyan]"):
                        ok, detail = provider_manager.test_connectivity()
                    if ok:
                        print_info(console, "AI Connected", f"{config.ai_provider} / {config.ai_model}: {detail}")
                    else:
                        print_error(console, "AI Connectivity Warning", detail)
                continue
            if raw.lower() == "/password":
                configure_password_interactive(config, console, prompter)
                continue
            if raw.lower().startswith("/ctf"):
                parts = raw.split(maxsplit=1)
                arg = parts[1].strip().lower() if len(parts) > 1 else ""
                if arg in {"on", "1", "true", "enable"}:
                    agent.set_ctf_mode(True)
                elif arg in {"off", "0", "false", "disable"}:
                    agent.set_ctf_mode(False)
                else:
                    agent.set_ctf_mode(not config.ctf_mode)
                state = "ACTIVATED" if config.ctf_mode else "DISABLED"
                print_info(
                    console,
                    f"CTF Mode {state}",
                    "CTF tools enabled: internal_ctf_crypto, internal_ctf_stego, exiftool, binwalk, strings, tshark, readelf, objdump, gobuster, nmap -sV -sC."
                    if config.ctf_mode
                    else "Switched back to standard assessment mode.",
                )
                continue
            if raw.lower() == "/report":
                agent.generate_reports()
                continue
            if raw.lower().startswith("/language"):
                parts = raw.split(maxsplit=1)
                lang = parts[1].strip().lower() if len(parts) > 1 else "english"
                lang_norm = "tanglish" if lang in {"ta", "tanglish"} else "english"
                config.language = lang_norm  # type: ignore[assignment]
                agent.ai_engine.default_language = lang_norm
                print_info(console, "Language Updated", f"Explanation language set to: {lang_norm}")
                continue
            if raw.lower().startswith("/provider"):
                parts = raw.split()
                if len(parts) >= 2:
                    try:
                        new_model = parts[2] if len(parts) >= 3 else None
                        provider_manager.switch_provider(parts[1], new_model)
                        print_info(console, "AI Provider Switched", f"Active: {config.ai_provider} / {config.ai_model}")
                    except ProviderError as exc:
                        print_error(console, "Provider Switch Error", str(exc))
                else:
                    print_key_value_table(console, "Current AI Provider", {"Provider": config.ai_provider, "Model": config.ai_model})
                continue
            if raw.lower() == "/clear":
                session = InvestigationSession.start_new(
                    memory=memory,
                    title="Interactive Investigation",
                    pre_authorized=config.authorized_targets,
                )
                agent = AlphaHunterAgent(
                    config=config,
                    console=console,
                    prompter=prompter,
                    session=session,
                    provider_manager=provider_manager,
                    registry=registry,
                )
                print_info(console, "New Session", f"Started isolated session #{session.session_id}")
                continue

            agent.handle_prompt(raw)
        except KeyboardInterrupt:
            console.print("\n[yellow]Operation cancelled. Returning to alpha-hunter prompt.[/yellow]")
        except Exception as exc:
            print_error(console, "Recovered Session Error", f"Operation failed safely: {exc}")


def run_oneshot_prompt(config: AppConfig, console: Console, prompt: str) -> int:
    """Execute a single natural-language request using the unified agent."""
    db, memory, provider_manager, registry, prompter = build_runtime(config, console)
    diag = collect_diagnostics(config, db, provider_manager, registry, check_remote_ai=False)
    render_banner(console, diag)

    session = InvestigationSession.start_new(
        memory=memory,
        title=f"One-shot: {prompt[:60]}",
        pre_authorized=config.authorized_targets,
    )
    agent = AlphaHunterAgent(
        config=config,
        console=console,
        prompter=prompter,
        session=session,
        provider_manager=provider_manager,
        registry=registry,
    )
    result = agent.handle_prompt(prompt, auto_report=True)
    return 0 if result.get("status") not in {"scope_denied", "invalid_target"} else 1


def _print_tools_table(console: Console, registry: ToolRegistry) -> None:
    table = Table(title="ALPHA HUNTER Security Tool Registry")
    table.add_column("Tool", style="bold cyan")
    table.add_column("Category")
    table.add_column("Status")
    table.add_column("Notes")
    for name, info in registry.availability_summary().items():
        status = "[green]Available[/green]" if info["installed"] else "[yellow]Not installed[/yellow]"
        note = str(info["path"]) if info["installed"] else str(info["install_hint"])
        table.add_row(name, str(info["category"]), status, note)
    console.print(table)


def _print_history_table(console: Console, memory: MemoryManager, latest_only: bool = False) -> None:
    sessions = memory.list_sessions(limit=1 if latest_only else 20)
    if not sessions:
        print_info(console, "Investigation History", "No sessions recorded yet.")
        return
    table = Table(title="Investigation History")
    table.add_column("ID", style="bold cyan", width=6)
    table.add_column("Title")
    table.add_column("Target")
    table.add_column("Execs", width=6)
    table.add_column("Findings", width=8)
    table.add_column("Status")
    table.add_column("Updated")
    for s in sessions:
        table.add_row(
            str(s["id"]),
            str(s["title"]),
            str(s.get("target") or "-"),
            str(s.get("exec_count", 0)),
            str(s.get("finding_count", 0)),
            str(s["status"]),
            str(s["updated_at"])[:19],
        )
    console.print(table)
