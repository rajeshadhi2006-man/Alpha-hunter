#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_DIR"

echo "[*] Setting up ALPHA HUNTER in: $REPO_DIR"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[-] python3 is required. Install with: sudo apt update && sudo apt install -y python3 python3-venv python3-pip"
    exit 1
fi

if ! python3 -m venv --help >/dev/null 2>&1; then
    echo "[!] python3-venv module missing. Installing via apt..."
    sudo apt-get update && sudo apt-get install -y python3-venv
fi

echo "[*] Creating virtual environment (.venv)..."
python3 -m venv .venv

echo "[*] Installing Python dependencies..."
.venv/bin/pip install --upgrade pip setuptools wheel
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install --no-build-isolation --no-deps -e .

if [ ! -f ".env" ] && [ -f ".env.example" ]; then
    cp .env.example .env
    chmod 600 .env
    echo "[+] Created .env from .env.example."
fi

# Prompt for API key in terminal if none is configured yet
if [ -t 0 ] && [ -f ".env" ] && ! grep -qE '^(GEMINI_API_KEY|GROQ_API_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY)=.+' .env; then
    echo ""
    echo "[?] No AI API key configured in .env yet."
    read -rp "    Select provider [gemini/groq/openai/anthropic] (default: gemini): " SELECTED_PROVIDER
    SELECTED_PROVIDER="${SELECTED_PROVIDER:-gemini}"
    read -rsp "    Paste API key for $SELECTED_PROVIDER (hidden, press Enter to skip): " INPUT_KEY
    echo ""
    if [ -n "$INPUT_KEY" ]; then
        case "$SELECTED_PROVIDER" in
            groq)
                KEY_NAME="GROQ_API_KEY"
                MODEL_NAME="qwen/qwen3.8-27b"
                ;;
            openai)
                KEY_NAME="OPENAI_API_KEY"
                MODEL_NAME="gpt-4o-mini"
                ;;
            anthropic)
                KEY_NAME="ANTHROPIC_API_KEY"
                MODEL_NAME="claude-3-5-sonnet-latest"
                ;;
            *)
                SELECTED_PROVIDER="gemini"
                KEY_NAME="GEMINI_API_KEY"
                MODEL_NAME="gemini-3.5-flash-lite"
                ;;
        esac
        sed -i "s|^AI_PROVIDER=.*|AI_PROVIDER=$SELECTED_PROVIDER|" .env
        sed -i "s|^AI_MODEL=.*|AI_MODEL=$MODEL_NAME|" .env
        sed -i "s|^${KEY_NAME}=.*|${KEY_NAME}=$INPUT_KEY|" .env
        chmod 600 .env
        echo "[+] API key saved safely to .env (chmod 600)."
    else
        echo "[!] Skipped. You can configure it anytime via: alpha-hunter setup"
    fi
fi

mkdir -p "$HOME/.local/bin"
ln -sf "$REPO_DIR/.venv/bin/alpha-hunter" "$HOME/.local/bin/alpha-hunter"
chmod +x "$REPO_DIR/.venv/bin/alpha-hunter"

echo ""
echo "[+] ALPHA HUNTER installation complete!"
echo "[*] Configure key   : alpha-hunter setup"
echo "[*] Password lock   : alpha-hunter set-password"
echo "[*] Run diagnostics : $REPO_DIR/.venv/bin/alpha-hunter doctor"
echo "[*] Launch agent    : alpha-hunter  (ensure ~/.local/bin is in PATH or run: source .venv/bin/activate)"
