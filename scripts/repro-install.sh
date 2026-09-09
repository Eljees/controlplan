#!/usr/bin/env bash
# Fresh-machine reproduction of the public README path.
# No Docker. No editable install. No second human terminal.
# Usage:
#   ./scripts/repro-install.sh
#   ./scripts/repro-install.sh --from-checkout
set -euo pipefail

FROM_CHECKOUT=0
if [[ "${1:-}" == "--from-checkout" ]]; then
  FROM_CHECKOUT=1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORKDIR="${AGENTCTL_REPRO_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/agentctl-repro.XXXXXX")}"
export AGENTCTL_DAEMON_HOME="${AGENTCTL_DAEMON_HOME:-$WORKDIR/daemon-home}"
export AGENTCTL_DAEMON_DRY="${AGENTCTL_DAEMON_DRY:-1}"
HOOKS="$WORKDIR/hooks"
STARTED="$(date +%s)"

fail() {
  echo "REPRO FAIL: $*" >&2
  exit 1
}

if command -v docker >/dev/null 2>&1; then
  echo "note: docker is present but must not be required"
fi

if [[ "$FROM_CHECKOUT" -eq 1 ]]; then
  command -v python3 >/dev/null || fail "python3 missing"
  python3 - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit(f"Python 3.11+ required, found {sys.version}")
PY
  if ! command -v pipx >/dev/null 2>&1; then
    python3 -m pip install --user pipx
    python3 -m pipx ensurepath >/dev/null 2>&1 || true
    export PATH="$HOME/.local/bin:$PATH"
  fi
  pipx install --force "$ROOT" || fail "pipx install failed"
fi

command -v controlplan >/dev/null || fail "controlplan not on PATH (pipx ensurepath?)"
command -v agentd >/dev/null || fail "agentd not on PATH"
command -v agent-sandbox >/dev/null || fail "agent-sandbox not on PATH"

mkdir -p "$WORKDIR/project" "$HOOKS"
cd "$WORKDIR/project"

controlplan --root "$WORKDIR/control" init --yes || fail "init --yes"
controlplan daemon install || fail "daemon install"
controlplan --root "$WORKDIR/control" install --claude --dir "$HOOKS" --no-smoke || fail "install --claude"
controlplan --root "$WORKDIR/control" doctor --hook-dir "$HOOKS" --no-sidecar --no-import-check || fail "doctor"
controlplan --root "$WORKDIR/control" uninstall --claude --dir "$HOOKS" || fail "uninstall"

ELAPSED=$(( $(date +%s) - STARTED ))
echo "REPRO PASS"
echo "workdir=$WORKDIR"
echo "elapsed_seconds=$ELAPSED"
echo "docker_required=no"
if [[ "$ELAPSED" -gt 300 ]]; then
  echo "REPRO WARN: exceeded 5 minute gate ($ELAPSED s)" >&2
  exit 2
fi
