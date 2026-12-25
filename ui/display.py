"""Rich terminal display helpers for pipeline stages, commands, and findings."""

from __future__ import annotations

from typing import Iterable, Mapping

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

SEVERITY_STYLES: dict[str, str] = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "bold cyan",
    "INFORMATIONAL": "bold blue",
}


def print_stage(console: Console, tag: str, message: str, style: str = "cyan") -> None:
    """Print a unified pipeline stage indicator."""
    console.print(f"[bold {style}][{tag}][/bold {style}] {message}")


def print_command_preview(
    console: Console,
    tool_name: str,
    argv: list[str],
    purpose: str,
    target: str | None = None,
    timeout: int = 120,
) -> None:
    """Display a structured command preview prior to authorization."""
    cmd_str = " ".join(argv)
    lines = [
        f"[bold white]Tool:[/bold white] {tool_name}",
        f"[bold white]Target:[/bold white] {target or 'Local / File / Log Scope'}",
        f"[bold white]Purpose:[/bold white] {purpose}",
        f"[bold white]Timeout:[/bold white] {timeout}s",
        f"[bold white]Command (shell=False):[/bold white] [bold green]{cmd_str}[/bold green]",
    ]
    console.print(
        Panel(
            "\n".join(lines),
            title="[bold yellow]Planned Operation Preview[/bold yellow]",
            border_style="yellow",
        )
    )


def print_error(console: Console, title: str, message: str) -> None:
    """Render an error panel."""
    console.print(Panel(message, title=f"[bold red]{title}[/bold red]", border_style="red"))


def print_info(console: Console, title: str, message: str) -> None:
    """Render an informational panel."""
    console.print(Panel(message, title=f"[bold cyan]{title}[/bold cyan]", border_style="cyan"))


def print_ai_reply(console: Console, title: str, message: str) -> None:
    """Render AI answers and analysis in blue font."""
    console.print(
        Panel(
            Text(message, style="bright_blue"),
            title=f"[bold bright_blue]{title}[/bold bright_blue]",
            border_style="bright_blue",
        )
    )


def print_key_value_table(console: Console, title: str, items: Mapping[str, str]) -> None:
    """Render a key-value table."""
    table = Table(title=title, show_header=True, header_style="bold cyan")
    table.add_column("Setting", style="bold white")
    table.add_column("Value")
    for k, v in items.items():
        table.add_row(str(k), str(v))
    console.print(table)


def print_findings_table(console: Console, findings: Iterable[Mapping[str, str]]) -> None:
    """Render security findings with severity styling."""
    findings_list = list(findings)
    if not findings_list:
        print_info(console, "Findings", "No vulnerabilities or security findings recorded.")
        return

    table = Table(title="Security Findings Summary", show_lines=True)
    table.add_column("Severity", width=15)
    table.add_column("Classification", width=22)
    table.add_column("Title", style="bold white")
    table.add_column("Target / Service")
    table.add_column("CVE / Confidence")

    for f in findings_list:
        sev = str(f.get("severity", "INFORMATIONAL")).upper()
        sev_text = Text(f" {sev} ", style=SEVERITY_STYLES.get(sev, "bold white"))
        cve = f.get("cve") or "None verified"
        conf = f.get("confidence", "Medium")
        target_svc = f"{f.get('target_host', 'N/A')} ({f.get('affected_service', 'N/A')}:{f.get('port', '-')})"
        table.add_row(
            sev_text,
            str(f.get("classification", "Informational observation")),
            str(f.get("title", "Untitled finding")),
            target_svc,
            f"{cve} / {conf}",
        )
    console.print(table)
