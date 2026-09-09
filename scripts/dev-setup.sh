#!/usr/bin/env bash
# Contributor one-command setup. Users should pipx/uv-tool install instead.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 not found. Need Python 3.11+." >&2
  exit 1
fi

python3 - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit(f"Python 3.11+ required, found {sys.version}")
PY

python3 -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install -U pip
pip install -e ".[dev]"
echo
echo "Developer venv ready."
echo "  source .venv/bin/activate"
echo "  python3 -m pytest -q tests/cli/test_onboard.py"
echo "Users: pipx install this repo; do not use this venv path."
