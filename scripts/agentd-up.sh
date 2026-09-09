#!/bin/sh
# Start the sidecar in Docker. CLI, hooks, and MCP stay on the host venv.
set -eu
root="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
cd "$root"

if [ ! -d .controlplan ]; then
  echo "run \`controlplan init --demo\` first (creates .controlplan)" >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  for candidate in \
    /usr/local/bin/docker \
    /opt/homebrew/bin/docker \
    /Applications/Docker.app/Contents/Resources/bin/docker
  do
    if [ -x "$candidate" ]; then
      PATH="$(dirname "$candidate"):$PATH"
      export PATH
      break
    fi
  done
fi
if ! command -v docker >/dev/null 2>&1; then
  echo "docker is not on PATH (open Docker Desktop, or add its CLI to PATH)" >&2
  exit 1
fi

export AGENTD_UID="${AGENTD_UID:-$(id -u)}"
export AGENTD_GID="${AGENTD_GID:-$(id -g)}"
docker compose up -d --build
echo "agentd on http://127.0.0.1:8745  (docker compose logs -f agentd)"
