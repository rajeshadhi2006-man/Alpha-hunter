"""ALPHA HUNTER CLI entrypoint supporting interactive, one-shot, and management commands."""

from __future__ import annotations

from typing import Optional

import typer
from rich.console import Console
from typer.core import TyperGroup

from core.auth import configure_password_interactive, require_terminal_login
from core.config import load_config, setup_logging
from reporting import next_report_base_path
from reporting.html_report import generate_html_report
from reporting.json_report import generate_json_report
from reporting.markdown_report import generate_markdown_report
from ui.banner import render_banner
from ui.display import print_error, print_info, print_key_value_table
from ui.terminal import (
    _print_history_table,
    _print_tools_table,
    build_runtime,
    collect_diagnostics,
    configure_api_key_interactive,
    run_interactive_session,
    run_oneshot_prompt,
)


class AlphaHunterGroup(TyperGroup):
    """Custom Typer group routing unknown positional text to one-shot `ask`."""

    def resolve_command(self, ctx, args: list[str]):
        if args and not args[0].startswith("-") and self.get_command(ctx, args[0]) is None:
            ask_cmd = self.get_command(ctx, "ask")
            if ask_cmd is not None:
                return "ask", ask_cmd, [" ".join(args)]
        return super().resolve_command(ctx, args)


app = typer.Typer(
    name="alpha-hunter",
    cls=AlphaHunterGroup,
    help="ALPHA HUNTER — Autonomous AI-Powered Cybersecurity CLI Agent.",
    add_completion=False,
    no_args_is_help=False,
)
console = Console()


@app.callback(invoke_without_command=True)
def default_command(
    ctx: typer.Context,
    no_log: bool = typer.Option(
        False,
        "--no-log",
        help="Disable saving file logs and SQLite session history to disk.",
    ),
    ctf: bool = typer.Option(
        False,
        "--ctf",
        help="Activate specialized CTF mode for challenge solving.",
    ),
) -> None:
    """Launch interactive ALPHA HUNTER terminal mode when no subcommand is given."""
    cfg = load_config()
    if no_log:
        import os

        os.environ["ALPHA_HUNTER_SAVE_LOGS"] = "false"
        os.environ["ALPHA_HUNTER_SAVE_HISTORY"] = "false"
        cfg.save_logs = False
        cfg.save_history = False
    if ctf:
        import os

        os.environ["ALPHA_HUNTER_CTF_MODE"] = "true"
        cfg.ctf_mode = True
    setup_logging(cfg)
    if not require_terminal_login(cfg, console):
        raise typer.Exit(code=1)
    if ctx.invoked_subcommand is not None:
        return
    run_interactive_session(cfg, console)


@app.command(hidden=True)
def ask(
    prompt: str = typer.Argument(..., help="One-shot natural-language cybersecurity prompt."),
) -> None:
    """Execute a one-shot natural-language request using the unified agent."""
    cfg = load_config()
    setup_logging(cfg)
    raise typer.Exit(code=run_oneshot_prompt(cfg, console, prompt))


@app.command()
def history(
    latest: bool = typer.Option(False, "--latest", help="Show only the latest investigation session."),
) -> None:
    """Display stored investigation sessions from SQLite."""
    cfg = load_config()
    setup_logging(cfg)
    _, memory, _, _, _ = build_runtime(cfg, console)
    _print_history_table(console, memory, latest_only=latest)


@app.command()
def report(
    session_id: Optional[int] = typer.Option(None, "--session", "-s", help="Session ID (defaults to latest)."),
    fmt: str = typer.Option("all", "--format", "-f", help="Report format: all, markdown, json, html."),
) -> None:
    """Generate Markdown, JSON, and/or HTML reports from a stored investigation."""
    cfg = load_config()
    setup_logging(cfg)
    _, memory, _, _, _ = build_runtime(cfg, console)

    target_session = memory.get_session(session_id) if session_id else memory.get_latest_session()
    if not target_session:
        print_error(console, "No Session Found", "No investigation session exists to report on.")
        raise typer.Exit(code=1)

    sid = int(target_session["id"])
    ctx = memory.get_session_context(sid)
    stem = next_report_base_path(cfg.reports_dir, sid)
    generated = []
    fmt_lower = fmt.lower()
    if fmt_lower in {"all", "md", "markdown"}:
        p = generate_markdown_report(ctx, stem.with_suffix(".md"))
        memory.record_report(sid, "markdown", str(p))
        generated.append(p)
    if fmt_lower in {"all", "json"}:
        p = generate_json_report(ctx, stem.with_suffix(".json"))
        memory.record_report(sid, "json", str(p))
        generated.append(p)
    if fmt_lower in {"all", "html"}:
        p = generate_html_report(ctx, stem.with_suffix(".html"))
        memory.record_report(sid, "html", str(p))
        generated.append(p)

    print_info(console, f"Session #{sid} Reports", "\n".join(f"- {p}" for p in generated))


@app.command()
def doctor() -> None:
    """Run startup diagnostics, AI connectivity test, and tool availability audit."""
    cfg = load_config()
    setup_logging(cfg)
    db, _, provider_manager, registry, _ = build_runtime(cfg, console)
    with console.status("[bold cyan]Checking AI connectivity and local security tools...[/bold cyan]"):
        diag = collect_diagnostics(cfg, db, provider_manager, registry, check_remote_ai=True)
    render_banner(console, diag, show_diagnostics=True)
    _print_tools_table(console, registry)


@app.command()
def config() -> None:
    """Display validated configuration (with API credentials masked)."""
    cfg = load_config()
    print_key_value_table(console, "ALPHA HUNTER Configuration", cfg.safe_summary())


@app.command()
def setup() -> None:
    """Interactively configure AI provider, model, and API key in local .env."""
    cfg = load_config()
    setup_logging(cfg)
    _, _, provider_manager, _, prompter = build_runtime(cfg, console)
    if configure_api_key_interactive(cfg, console, prompter, provider_manager):
        with console.status("[bold cyan]Testing AI connectivity...[/bold cyan]"):
            ok, detail = provider_manager.test_connectivity()
        if ok:
            print_info(console, "AI Ready", f"Connected ({cfg.ai_provider} / {cfg.ai_model})")
        else:
            print_error(console, "Connectivity Warning", detail)


@app.command(name="set-password")
def set_password(
    disable: bool = typer.Option(False, "--disable", help="Disable the terminal startup password lock."),
) -> None:
    """Set, update, or disable the terminal startup password."""
    cfg = load_config()
    setup_logging(cfg)
    _, _, _, _, prompter = build_runtime(cfg, console)
    if not configure_password_interactive(cfg, console, prompter, disable=disable):
        raise typer.Exit(code=1)


def cli_entry() -> None:
    """Console script entry point."""
    app()


if __name__ == "__main__":
    cli_entry()
