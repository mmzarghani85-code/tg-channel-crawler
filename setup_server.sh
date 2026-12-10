#!/usr/bin/env bash
set -euo pipefail

echo "=== Installing Linux Dependencies for Headless RDP & Python Watcher ==="
if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update -y
  sudo apt-get install -y python3 python3-venv python3-pip xvfb freerdp2-x11 xdotool
fi

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi

source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements_watcher.txt

mkdir -p data scripts

echo ""
echo "=== Setup Complete ==="
echo "1. Copy .env.watcher.example values into your .env file (TG_API_ID, TG_API_HASH, etc.)"
echo "2. Edit channel_rules.json with your target channel usernames/IDs"
echo "3. Run ./run_watcher.sh ONCE to enter your Telegram phone + login code"
echo "4. Enable 24/7 systemd service:"
echo "   sudo cp tg-watcher.service /etc/systemd/system/ && sudo systemctl enable --now tg-watcher"
