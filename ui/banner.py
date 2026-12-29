"""ALPHA HUNTER ASCII logo and startup diagnostics banner."""

from __future__ import annotations

from dataclasses import dataclass

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

LOGO_LINES: list[tuple[str, str]] = [
    (r"      /\        /\       ___   __   ___  __ __ ___ ", "bold bright_cyan"),
    (r"     /  \______/  \     / _ | / /  / _ \/ // // _ |", "bold bright_cyan"),
    (r"    /  /\  __  /\  \   / __ |/ /__/ ___/ _  // __ |", "bold cyan"),
    (r"   |  |  |(__)|  |  | /_/ |_/____/_/  /_//_//_/ |_|", "bold bright_blue"),
    (r"    \  \  \__/  /  /     __ __ __  __ _  __ ______ ____ ___ ", "bold bright_blue"),
    ("     \\  \\______/  /     / // // / / // |/ //_  __// __// _ \\", "bold blue"),
    (r"      \___/\/\___/     / _  // /_/ //    /  / /  / _/ / , _/", "bold blue"),
    (r"                      /_//_/ \____//_/|_/  /_/  /___//_/|_| ", "bold cyan"),
]

ASCII_LOGO = "\n".join(line for line, _ in LOGO_LINES)
TAGLINE = "Think Like AI. Operate Like a Security Engineer."
CREATOR = "RAJESH S"
CREATOR_TAGLINE = "Crafted by RAJESH S  |  Precision. Intelligence. Control."


@dataclass
class StartupDiagnostics:
    """Status snapshot rendered during ALPHA HUNTER startup."""

    kali_detected: bool
    os_name: str
    python_version: str
    ai_provider: str
    ai_model: str
    ai_connected: bool
    ai_status_detail: str
    tools_available: int
    tools_total: int
    database_ready: bool
    config_valid: bool
    is_root: bool = False


def render_banner(
    console: Console,
    diag: StartupDiagnostics,
    show_diagnostics: bool = False,
) -> None:
    """Render the ALPHA HUNTER crest logo and optional diagnostics panel."""
    header = Text()
    for line, style in LOGO_LINES:
        header.append(line + "\n", style=style)

    header.append("\n")
    header.append("   [ AI CYBERSECURITY INTELLIGENCE ]  ", style="bold white")
    if diag.ai_connected:
        header.append(f"{diag.ai_provider} / {diag.ai_model}", style="bold bright_cyan")
    else:
        header.append(f"{diag.ai_provider} ({diag.ai_status_detail})", style="bold yellow")
    header.append("\n")
    header.append(f"   >> {TAGLINE} <<\n", style="italic bright_blue")
    header.append(f"   {CREATOR_TAGLINE}", style="bold cyan")

    console.print(Panel(header, border_style="bright_blue", padding=(1, 2)))

    if not show_diagnostics:
        return

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Indicator", style="bold white", width=22)
    table.add_column("Status")

    def _badge(ok: bool, yes_text: str, no_text: str, warn: bool = False) -> Text:
        if ok:
            return Text(f"[+] {yes_text}", style="bold green")
        if warn:
            return Text(f"[!] {no_text}", style="bold yellow")
        return Text(f"[-] {no_text}", style="bold red")

    table.add_row(
        "Kali Linux",
        _badge(diag.kali_detected, f"Detected ({diag.os_name})", f"Not detected ({diag.os_name})", warn=True),
    )
    table.add_row(
        "Python Environment",
        Text(f"[+] Python {diag.python_version}", style="bold green"),
    )
    table.add_row(
        "Privilege Mode",
        Text("[!] Running as root (prefer least privilege)", style="bold yellow")
        if diag.is_root
        else Text("[+] Non-root user (least privilege)", style="bold green"),
    )
    table.add_row(
        "AI Engine",
        _badge(
            diag.ai_connected,
            f"Connected ({diag.ai_provider} / {diag.ai_model})",
            f"{diag.ai_provider} / {diag.ai_model} - {diag.ai_status_detail}",
            warn=True,
        ),
    )
    table.add_row(
        "Tool Registry",
        Text(
            f"[+] Initialized ({diag.tools_available}/{diag.tools_total} local tools detected)",
            style="bold green" if diag.tools_available > 0 else "bold yellow",
        ),
    )
    table.add_row(
        "Database Status",
        _badge(diag.database_ready, "SQLite Ready", "Database Unavailable"),
    )
    table.add_row(
        "Configuration",
        _badge(diag.config_valid, "Validated", "Configuration Warning", warn=True),
    )
    table.add_row(
        "Investigation",
        Text("[+] Ready", style="bold green"),
    )

    console.print(Panel(table, title="[bold cyan]System Diagnostics[/bold cyan]", border_style="bright_blue"))
