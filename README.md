# ALPHA HUNTER

**Think Like AI. Operate Like a Security Engineer.**

ALPHA HUNTER is a unified, autonomous AI-powered cybersecurity CLI agent engineered natively for Kali Linux. It integrates AI task understanding, multi-stage investigation planning, strict target scope enforcement, explicit user approval, controlled `shell=False` command execution, real evidence analysis, SQLite investigation memory, and professional reporting into one continuous terminal interface.

## Key Capabilities

- **Unified AI + CLI Pipeline**: Natural-language task understanding, strategy planning, tool selection, validation, approval, execution, and evidence analysis in a single terminal session.
- **Provider-Independent AI Engine**: Supports Google Gemini (default), OpenAI, and Anthropic Claude with strict Pydantic structured outputs and English/Tanglish explanations.
- **Strict Execution Security**:
  - `subprocess` with `shell=False` and structured argument lists only.
  - Explicit tool allowlist and banned-flag policy enforcement.
  - Target authorization scope enforcement (`ScopeManager`).
  - Interactive `[1] Approve [2] Reject [3] Explain [4] Modify parameters [5] Cancel` gate before execution.
  - Execution timeouts, output size caps, POSIX resource limits, and credential redaction.
- **Modular Security Tool Registry**:
  - **Network**: `nmap`, `nc`, `tshark`, `capinfos`
  - **Web Security**: `internal_http` (built-in), `whatweb`, `nuclei`, `nikto`, `gobuster`, `zaproxy`, `curl`
  - **Digital Forensics & Stego**: `exiftool`, `binwalk`, `strings`, `file`, `foremost`, `vol`
  - **Cryptography**: `openssl`, `john`, `hashcat`
  - **Reverse Engineering**: `readelf`, `objdump`, `gdb`, `r2`
  - **SOC & Log Analysis**: `internal_log_parser` (built-in), `journalctl`, `grep`, `awk`
- **Evidence-Based Vulnerability Engine**: Differentiates confirmed vulnerabilities, potential vulnerabilities, unverified suspicions, and informational observations, with optional NVD API 2.0 CVE lookup and attribution.
- **Persistent Investigation Memory**: Isolated SQLite sessions storing prompts, plans, executions, outputs, findings, and generated reports.
- **Multi-Format Reporting**: Exports Markdown, JSON, and HTML reports to `reports/`.

## Installation on Kali Linux

```bash
git clone https://github.com/rajeshadhi2006-man/Alpha-hunter.git
cd Alpha-hunter
bash install_kali.sh
```

Then configure your API key right in the terminal (if skipped during setup):

```bash
alpha-hunter setup
```

Or edit `.env` directly (`chmod 600 .env`). Never commit `.env`.

Verify installation and launch:

```bash
alpha-hunter doctor
alpha-hunter
```

<details>
<summary>Manual installation steps (PEP 668 virtual environment)</summary>

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
pip install --no-build-isolation --no-deps -e .
cp .env.example .env
```

</details>

## Usage

### Interactive Mode

```bash
alpha-hunter
```

### One-Shot Mode

```bash
alpha-hunter "Find open ports on my authorized lab server 192.168.1.10"
```

### Management Commands

```bash
alpha-hunter doctor
alpha-hunter config
alpha-hunter history
alpha-hunter history --latest
alpha-hunter report
```

## Running Automated Tests

```bash
pytest -v
```
