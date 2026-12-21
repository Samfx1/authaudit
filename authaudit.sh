#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="$SCRIPT_DIR/authaudit.py"

cat <<'BANNER'

  █████╗ ██╗   ██╗████████╗██╗  ██╗ █████╗ ██╗   ██╗██████╗ ██╗████████╗
 ██╔══██╗██║   ██║╚══██╔══╝██║  ██║██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝
 ███████║██║   ██║   ██║   ███████║███████║██║   ██║██║  ██║██║   ██║
 ██╔══██║██║   ██║   ██║   ██╔══██║██╔══██║██║   ██║██║  ██║██║   ██║
 ██║  ██║╚██████╔╝   ██║   ██║  ██║██║  ██║╚██████╔╝██████╔╝██║   ██║
 ╚═╝  ╚═╝ ╚═════╝    ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝

BANNER

echo "  CYTRIX  //  AUTHAUDIT  v1.0"
echo "  ─────────────────────────────────────────────────────────────"
echo "  Authentication defense validator"
echo "  Authorized testing · incident response only"
echo ""

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 not found" >&2; exit 1
fi

if ! python3 -c "import httpx" >/dev/null 2>&1; then
    echo "[*] Installing httpx..."
    python3 -m pip install --quiet --user httpx
fi
if ! python3 -c "import rich" >/dev/null 2>&1; then
    echo "[*] Installing rich..."
    python3 -m pip install --quiet --user rich
fi

if [ ! -f "$PY" ]; then
    echo "ERROR: authaudit.py not found at $PY" >&2; exit 1
fi

exec python3 "$PY" "$@"