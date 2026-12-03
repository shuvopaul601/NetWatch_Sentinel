#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [[ ! -x .venv/bin/python ]]; then
  echo "[ERROR] Environment not found. Run ./setup.sh first."
  exit 1
fi

echo "Available interfaces:"
.venv/bin/python -m netwatch --list-interfaces
echo
read -r -p "Enter exact interface name: " NETWATCH_INTERFACE
if [[ -z "$NETWATCH_INTERFACE" ]]; then
  echo "[ERROR] No interface selected."
  exit 1
fi

exec .venv/bin/python -m netwatch --interface "$NETWATCH_INTERFACE"
