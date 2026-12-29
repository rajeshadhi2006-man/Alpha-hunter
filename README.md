<div align="center">

# ALPHA HUNTER

**Think Like AI. Operate Like a Security Engineer.**

*Autonomous AI-Powered Cybersecurity CLI Agent for Kali Linux*  
*Crafted by **RAJESH S** — Precision. Intelligence. Control.*

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](pyproject.toml)
[![Platform: Kali Linux](https://img.shields.io/badge/Platform-Kali%20Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)](install_kali.sh)
[![Execution: shell=False](https://img.shields.io/badge/Execution-shell%3DFalse-16A34A?style=for-the-badge)](#security-first-cli-architecture)
[![AI Providers](https://img.shields.io/badge/AI-Gemini%20%7C%20Groq%20%7C%20OpenAI%20%7C%20Claude-0284C7?style=for-the-badge)](#supported-ai-backends)

</div>

---

**ALPHA HUNTER** unifies natural-language AI reasoning and controlled Kali Linux CLI operations inside a single terminal session. Describe an authorized security task in plain English (or Tanglish), and ALPHA HUNTER extracts targets, verifies scope, plans multi-stage investigations, previews validated commands (`shell=False`), requires explicit approval, captures real tool output, analyzes evidence, and generates professional Markdown, JSON, and HTML reports.

> [!IMPORTANT]
> **Authorized Use Only:** ALPHA HUNTER enforces explicit target scope checks and interactive command approval before running assessments. Use it strictly on systems, labs, and files for which you have ownership or written authorization.

---

## Table of Contents

- [Unified AI + CLI Pipeline](#unified-ai--cli-pipeline)
- [Key Capabilities](#key-capabilities)
- [Security-First CLI Architecture](#security-first-cli-architecture)
- [Supported AI Backends](#supported-ai-backends)
- [Integrated Security Tools](#integrated-security-tools)
- [Quick Start on Kali Linux](#quick-start-on-kali-linux)
- [Usage Guide](#usage-guide)
- [9-Stage Investigation & Reporting](#9-stage-investigation--reporting)
- [Project Architecture](#project-architecture)
- [Testing](#testing)

---

## Unified AI + CLI Pipeline

```mermaid
flowchart LR
    A[Natural Language Prompt] --> B[AI Task Understanding]
    B --> C[Target & Scope Verification]
    C --> D[Multi-Stage Planner & Tool Selection]
    D --> E[CommandValidator & Allowlist]
    E --> F[Interactive User Approval Gate]
    F --> G[Controlled Execution Engine shell=False]
    G --> H[Real Output Capture & Evidence Analysis]
    H --> I[FindingEngine & NVD CVE Lookup]
    I --> J[SQLite Memory & MD/JSON/HTML Reports]
```

Both interactive (`alpha-hunter`) and one-shot (`alpha-hunter "..."`) interfaces execute on the exact same unified agent pipeline with persistent SQLite session memory.

---

## Key Capabilities

- **Single Unified Terminal Session:** Natural-language Q&A, reconnaissance, web inspection, forensics, SOC log triage, and report generation without switching modes.
- **Pydantic-Validated AI Planning:** Structured `TaskIntent`, `InvestigationPlan`, `PlannedStep`, and `EvidenceAnalysisResult` schemas prevent free-form AI strings from reaching command execution.
- **Dynamic Multi-Stage Follow-Ups:** Subsequent steps adapt to actual prior evidence (e.g., discovering open HTTP ports in Nmap proposes targeted HTTP security header checks).
- **Evidence-Based Vulnerability Engine:** Strictly separates **Confirmed vulnerability**, **Potential vulnerability**, **Unverified suspicion**, and **Informational observation**—never fabricating CVEs or reporting vulnerabilities from banners alone.
- **Live CVE Enrichment:** Validates CVE IDs and queries the official NVD API 2.0 (`services.nvd.nist.gov`) with source URLs and UTC retrieval timestamps when internet access is available.
- **Persistent Isolated Memory:** SQLite stores sessions, prompts, plans, approvals, outputs, findings, and generated report paths while scrubbing credentials.
- **Bilingual Explanations:** Supports clear English and Tanglish explanations (`/language tanglish` or `/language english`).

---

## Security-First CLI Architecture

| Control | Implementation | Source |
|---|---|---|
| **No Shell Injection** | `subprocess.Popen(..., shell=False)` with structured `list[str]` arguments | [core/command_engine.py](core/command_engine.py) |
| **Explicit Allowlist** | Only approved security tools permitted; shells (`bash`, `sh`, `cmd`, `powershell`, `python`) blocked | [core/command_validator.py](core/command_validator.py) |
| **Policy & Flag Guardrails** | Blocks dangerous flags (`nmap --interactive`, `nc -e`, `gdb -ex`, `awk system()`) and shell metacharacters | [core/command_validator.py](core/command_validator.py) |
| **Scope Enforcement** | Validates IPv4/IPv6, CIDR ranges, hostnames, URLs, and local file targets against authorized scope | [core/scope_manager.py](core/scope_manager.py) |
| **Interactive Approval Gate** | `[1] Approve` · `[2] Reject` · `[3] Explain` · `[4] Modify parameters` · `[5] Cancel` | [core/approval.py](core/approval.py) |
| **Resource & Output Caps** | Per-command timeouts, capped stdout/stderr buffers, POSIX `RLIMIT_AS` / `RLIMIT_CPU`, Ctrl+C cancellation | [core/command_engine.py](core/command_engine.py) |
| **Credential Protection** | `.env` excluded in `.gitignore`, masked display, log filter + SQLite sanitizer (`AIza*`, `AQ.*`, `gsk_*`, `sk-*`) | [core/config.py](core/config.py), [core/memory.py](core/memory.py) |

---

## Supported AI Backends

Configure any provider via `alpha-hunter setup`, `/apikey`, or `.env`:

| Provider | Default Model | Notes |
|---|---|---|
| **Groq** (`groq`) | `qwen/qwen3.8-27b` | Ultra-fast cloud inference with automatic model fallback across enabled Groq models |
| **Google Gemini** (`gemini`) | `gemini-3.5-flash-lite` | Structured JSON output with automatic fallback on deprecated (`404`) or busy (`503`) models |
| **OpenAI** (`openai`) | `gpt-4o-mini` | Supports standard OpenAI or custom `OPENAI_BASE_URL` (e.g., **Ollama** `http://localhost:11434/v1`, **OpenRouter**, **Cerebras**) |
| **Anthropic Claude** (`anthropic`) | `claude-3-5-sonnet-latest` | Claude Messages API with Pydantic JSON validation |
| **Offline Heuristic Mode** | Built-in | Works without an active API key for deterministic task routing, execution, and reporting |

---

## Integrated Security Tools

Tool availability is audited automatically on startup and via `alpha-hunter doctor`, with Kali `apt` install instructions for any missing binaries.

| Domain | Tools & Built-In Analyzers |
|---|---|
| **Network Security** | `nmap`, `nc`, `tshark`, `capinfos` |
| **Web Security** | `internal_http` *(built-in HTTP/TLS header analyzer)*, `whatweb`, `nuclei`, `nikto`, `gobuster`, `zaproxy`, `curl` |
| **Digital Forensics & Stego** | `exiftool`, `binwalk`, `strings`, `file`, `foremost`, `vol` *(Volatility 3)* |
| **Cryptography** | `openssl`, `john`, `hashcat` |
| **Reverse Engineering** | `readelf`, `objdump`, `gdb`, `r2` *(Radare2)* |
| **SOC & Log Analysis** | `internal_log_parser` *(built-in brute-force & sudo triage)*, `journalctl`, `grep`, `awk` |

---

## Quick Start on Kali Linux

### 1. Clone and Install

```bash
git clone https://github.com/rajeshadhi2006-man/Alpha-hunter.git
cd Alpha-hunter
bash install_kali.sh
```

`install_kali.sh` creates an isolated `.venv` (PEP 668 compliant), installs dependencies, registers the `alpha-hunter` CLI in `~/.local/bin`, initializes `.env` (`chmod 600`), and lets you configure your API key right in the terminal.

### 2. Ensure `~/.local/bin` Is on `PATH`

```bash
export PATH="$HOME/.local/bin:$PATH"
```

### 3. Configure or Switch Your AI Key Anytime

```bash
alpha-hunter setup
```

### 4. Verify Diagnostics & Launch

```bash
alpha-hunter doctor
alpha-hunter
```

*(Optional)* Install any missing Kali tools from the `doctor` output:

```bash
sudo apt update && sudo apt install -y nmap whatweb nikto gobuster nuclei tshark libimage-exiftool-perl binwalk openssl
```

---

## Usage Guide

### Interactive Session

```bash
alpha-hunter
```

Example natural-language prompts at `alpha-hunter >`:

```text
Find open ports and vulnerabilities on 127.0.0.1
Analyze the HTTP security headers of https://lab.internal
Investigate suspicious authentication logs in /var/log/auth.log
Analyze this PCAP file capture.pcap
Check this image sample.png for hidden metadata
Analyze this ELF binary app.elf
Explain the highest-severity finding
Generate the final report
```

### In-Session Shortcuts

| Shortcut | Action |
|---|---|
| `/tools` | Display all 28 security tool adapters and installation status |
| `/scope` | Show authorized targets for the active session |
| `/history` | List previous investigation sessions from SQLite |
| `/report` | Export Markdown, JSON, and HTML reports for the current session |
| `/language <en\|ta>` | Switch explanations between English and Tanglish |
| `/provider <name> [model]` | Switch AI provider/model at runtime |
| `/apikey` | Configure or update your API provider and key in `.env` (hidden input) |
| `/clear` | Start a new isolated investigation session |
| `/help` | Show built-in help and example prompts |
| `exit` / `quit` / `Ctrl+D` | Save session and exit ALPHA HUNTER |

### One-Shot & Management CLI Commands

```bash
alpha-hunter "Find open ports on my authorized lab server 192.168.1.10"
alpha-hunter doctor            # Check OS, AI connectivity, DB, and tools
alpha-hunter config            # View validated config (API keys masked)
alpha-hunter setup             # Configure AI provider & API key interactively
alpha-hunter history           # List all saved sessions
alpha-hunter history --latest  # Show the latest session summary
alpha-hunter report            # Export reports for the latest session
alpha-hunter report -s 3 -f html
```

---

## 9-Stage Investigation & Reporting

1. Scope verification
2. Reconnaissance
3. Service identification
4. Service-specific investigation
5. Vulnerability assessment
6. Evidence validation
7. Risk assessment
8. Remediation guidance
9. Report generation

Reports are saved in `reports/` (`assessment_<id>.md`, `assessment_<id>.json`, and HTML-escaped `assessment_<id>.html`) with all 13 sections: Executive Summary, Assessment Scope, Methodology, Tools Used, Commands Executed, Findings, Evidence, Severity Assessment, Risk Analysis, Remediation Recommendations, Verification Steps, Limitations, and Assessment Timestamp.

---

## Project Architecture

```text
Alpha-hunter/
├── main.py                  # Typer CLI & custom command routing
├── pyproject.toml           # Package metadata & alpha-hunter entry point
├── requirements.txt         # Runtime & test dependencies
├── install_kali.sh          # Kali Linux automated installer
├── .env.example             # Environment configuration template
├── core/
│   ├── agent.py             # Unified AI + CLI orchestration loop
│   ├── ai_engine.py         # NLU, planning, evidence analysis, Tanglish support
│   ├── approval.py          # Interactive [1]-[5] execution approval gate
│   ├── command_engine.py    # Controlled subprocess (shell=False) execution engine
│   ├── command_validator.py # Tool allowlist, policy & flag validation
│   ├── config.py            # .env discovery, validation & secret masking
│   ├── memory.py            # Isolated SQLite persistence & secret scrubbing
│   ├── planner.py           # Multi-stage evidence-driven planner
│   ├── provider_manager.py  # Runtime AI provider switching & diagnostics
│   ├── scope_manager.py     # Target classification & authorization enforcement
│   └── session.py           # Active investigation session coordination
├── providers/               # Gemini, OpenAI/Groq/Ollama-compatible, Anthropic backends
├── tools/                   # Modular security tool adapters & central ToolRegistry
├── modules/                 # Domain workflows (network, web, vuln, soc, forensics, crypto, stego, reverse, ctf)
├── analysis/                # Evidence bundling, severity classification, NVD CVE lookup, remediation
├── reporting/               # Markdown, JSON, and HTML report generators
├── ui/                      # Rich ASCII banner, bright-blue AI replies, Prompt Toolkit input
├── database/                # SQLite schema & connection manager
├── tests/                   # Automated pytest suite
├── reports/                 # Generated assessment reports
└── logs/                    # Redacted operational logs
```

---

## Testing

Run the automated test suite inside the virtual environment:

```bash
.venv/bin/pytest -v
```

Coverage across [tests/](tests/):
- `test_agent.py` — Config `.env` discovery, secret redaction, SQLite isolation, task classification, mocked AI providers, Gemini `404`/`503` failover, Groq provider config, instant greeting fast-path, `Ctrl+C`/error session recovery, approval workflows, and NVD CVE parsing
- `test_command_validator.py` — Allowlist enforcement, shell blocking, metacharacter rejection, banned flags, and scope checks
- `test_scope.py` — IPv4/IPv6, CIDR, URL, hostname, file scope matching, and injection rejection
- `test_tools.py` — Tool registry, Nmap/Nuclei/Nikto/Gobuster/WhatWeb/ExifTool parsers, unapproved execution blocks, timeouts, output caps, and built-in HTTP/log analyzers
- `test_reporting.py` — 13-section Markdown/JSON/HTML reports, HTML XSS escaping, bright-blue AI styling, and Typer CLI commands (`config`, `history`, `setup`, one-shot routing)

---

## License & Disclaimer

Intended strictly for authorized security testing, defensive engineering, and educational lab assessments.
