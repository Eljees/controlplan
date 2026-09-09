# Extra install notes

The supported user path is in the README: `pipx` or `uv tool`, then `controlplan init --yes`.

Fresh-machine reproduction (CI + script): [install-repro.md](install-repro.md).

This page is for platform notes contributors can own.

## Supported

- **pipx** — `pipx install git+https://github.com/controlplan-dev/controlplan.git` until the `controlplan` package is on PyPI
- **uv tool** — same git URL with `uv tool install`

## Help wanted / good first issue

| Platform | Status | File to edit |
| --- | --- | --- |
| Homebrew | Not yet | this file + a future formula |
| Fedora / RHEL | Notes missing | this file |
| Arch Linux | Notes missing | this file |
| Nix | Notes missing | this file |
| Debian / Ubuntu packages | Notes missing | this file |
| zsh / fish completions | Not shipped | `src/agentctl/` + this file |

Do not add Docker as a required step. Docker is optional for contributors who want `agentd` in a container.
