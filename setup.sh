#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

echo
echo "=========================================="
echo "     NETWATCH SENTINEL - UNIX SETUP"
echo "=========================================="
echo

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 was not found. Install Python 3.10 or newer."
  exit 1
fi

python3 - <<'PY'
import sys
if sys.version_info < (3, 10):
    raise SystemExit("Python 3.10 or newer is required.")
print(f"Using Python {sys.version.split()[0]}")
PY

if [[ "$(uname -s)" == "Linux" ]]; then
  echo "[INFO] Linux detected. Ensure libpcap is installed."
  echo "Debian/Ubuntu/Kali example: sudo apt install libpcap0.8 libpcap-dev"
elif [[ "$(uname -s)" == "Darwin" ]]; then
  echo "[INFO] macOS detected. Ensure BPF/libpcap capture access is available."
fi

if [[ ! -d .venv ]]; then
  echo "[1/3] Creating virtual environment..."
  python3 -m venv .venv
else
  echo "[1/3] Virtual environment already exists."
fi

echo "[2/3] Upgrading pip..."
.venv/bin/python -m pip install --upgrade pip

echo "[3/3] Installing dependencies..."
.venv/bin/python -m pip install -r requirements.txt

echo
echo "[SUCCESS] Setup completed."
echo "Launch GUI with: ./run_gui.sh"
echo "Launch CLI with: ./run_cli.sh"
echo
echo "Note: packet capture may require sudo or OS-specific capture permissions."
