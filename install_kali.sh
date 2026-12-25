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
    echo "[+] Created .env from .env.example (add your GEMINI_API_KEY in .env)."
fi

mkdir -p "$HOME/.local/bin"
ln -sf "$REPO_DIR/.venv/bin/alpha-hunter" "$HOME/.local/bin/alpha-hunter"
chmod +x "$REPO_DIR/.venv/bin/alpha-hunter"

echo ""
echo "[+] ALPHA HUNTER installation complete!"
echo "[*] Run diagnostics : $REPO_DIR/.venv/bin/alpha-hunter doctor"
echo "[*] Launch agent    : alpha-hunter  (ensure ~/.local/bin is in PATH or run: source .venv/bin/activate)"
