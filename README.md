# ControlPlan

Know whether your coding agent actually did the job. Agents do not certify their own success.

![ControlPlan demo: Claude says done; verification is 4/6; existing session and token still work; DO NOT MERGE; then FIX REMAINING and 6/6 MERGE](media/demo.svg)

```
YOU                  CLAUDE               CONTROLPLAN
Implement user       Done.                4 / 6 verified
suspension.                               FAIL existing session
                                          FAIL existing token
                                          DO NOT MERGE
```

Then `FIX REMAINING`. The agent fixes it. `6 / 6` · `MERGE`.

**Works with:** Claude Code · Cursor · Codex / MCP  
**Experimental:** Copilot · Cline · Roo — install success is not intercept proof.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Roadmap](ROADMAP.md) · [Support](SUPPORT.md) · [Adapter kit](adapters/AUTHORING.md)

## Install

Python 3.11+. No Docker. No venv for the normal path.

```bash
pipx install git+https://github.com/controlplan-dev/controlplan.git
```

`uv tool install git+https://github.com/controlplan-dev/controlplan.git` is the same. When the package is on PyPI this becomes `pipx install controlplan` / `uv tool install controlplan`. Homebrew comes later.

That puts **`controlplan`**, **`agentd`**, and **`agent-sandbox`** on your PATH.

## Quick start

```bash
cd /path/to/your-project
controlplan init --yes
controlplan daemon install
controlplan daemon start
controlplan install --claude
controlplan doctor
```

Start Claude Code normally. Watch with `controlplan watch --follow`.

Want the 60-second reason this exists?

```bash
controlplan quickstart
```

`init --yes` creates `user:owner`, `agent:coder`, and read/write file grants. `install --claude` issues the runtime credential, writes the hook, and runs a local ALLOW/DENY smoke test. Sandbox is optional (`controlplan sandbox coverage`). Uninstall: `controlplan uninstall --claude` and `controlplan daemon uninstall`.

Contributor clone / editable install: [CONTRIBUTING.md](CONTRIBUTING.md) (`./scripts/dev-setup.sh`).

## Three programs

| Program | Role | Stays running? |
| --- | --- | --- |
| `controlplan` | Control-plane CLI | No |
| `agentd` | Authority decision boundary. Never executes the agent. | Yes — `controlplan daemon start` (LaunchAgent / systemd --user). Loopback `127.0.0.1:8745` only. |
| `agent-sandbox` | Effect containment for processes it launches | No |

S1 isolates CLI agents and commands launched inside its workspace. It does not sandbox arbitrary GUI editor processes operating on the host checkout.

## Editors

```bash
controlplan install --claude          # beta supported
controlplan install --cursor          # beta supported
controlplan install --mcp             # Codex and other MCP clients
controlplan install --ide             # Control Plan panel
# experimental: --copilot --cline --roo
```

Reload the editor after install. If `agentd` is down, tools are denied.

## Using the control plane

```bash
controlplan status
controlplan doctor --fix
controlplan check --actor agent:coder --tool read_file --occurrence session:first
controlplan verify --tests . --contract contracts/task.yaml --no-audit
controlplan task proof
controlplan task remaining
```

`--demo` also seeds billing. Bare `bash` is `risk:critical`; prefer `bash:git`. How to write contracts: [contracts/README.md](contracts/README.md).

Python frameworks wrap tools before they run (`adapters.langchain`, `adapters.aider`, …). Denied calls raise `adapters.gate.ToolDenied`.

## What you will see

| Command | Output |
| --- | --- |
| `doctor` | PATH, sidecar health, hook/MCP, runtime policy, next command |
| `status` / `sync` | Desired vs runtime policy. `STALE` is fail-closed |
| `watch` | Live session from `records.sqlite` (`--follow`, `--changes`) |
| `verify` / `task proof` | Independent completion. Agent “I finished” is not an input. Exit `0` only on `PASS` / `MERGE` |
| `conformance` | Adapter intercept matrix. Install-succeeds is not intercept-proven |
| `sandbox plan` / `coverage` | S1 isolation beside `agentd`. Not `authorize()` |
| `corpus score` | Gold corpus vs frozen truth. Precision before coverage |

Sidecar HTTP is loopback only: `/health`, `/v1/policy`, `/v1/sync`, `/v1/intercept`, `/v1/events`. Intercept never takes an `execute` callable.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `agentctl: command not found` | pipx/uv tool bin dir is not on PATH. `pipx ensurepath` |
| `doctor` says sidecar not reachable | `controlplan daemon start`. Docker is optional and not the normal path |
| Editor tools all deny after install | Sidecar down, expired credential, or you did not reload the editor |
| `write_file` allows but `bash` denies | Expected after `init --yes`. Grant a program-scoped shell if you need one |
| Grant shows but sidecar still denies | `controlplan status` is `STALE`; `controlplan sync` |
| `verify` is huge / slow | You omitted `--no-audit` |

## What ships

| Layer | Role |
| --- | --- |
| `control_kernel` | Identity, local policy, `authorize(actor, tool, target, occurrence, arguments)`, signed trust log |
| `agentd` | Long-running local intercept. Never executes a posted `execute` callable |
| `controlplan` | One-shot CLI |
| `agent-sandbox` | S1 containment. `agentd` does not import it |
| `adapters` | Claude / Cursor / MCP plus experimental Copilot / Cline / Roo. Authoring: [adapters/AUTHORING.md](adapters/AUTHORING.md) |
| `@controlplan/sdk` | TypeScript compiled-ABox `authorize()` + sidecar client (`sdk/typescript`) |

Hot path: no LLM, no network. The library import name is `control_kernel`; the installable distribution is `controlplan`.

**Not in this release:** Stall Guard, editor approvals, fleet, hosted accounts, `controlplan ui`.

## Security model

**Boundary:** single-user local control plane. Level 2 binds a runtime credential to an Agent identity. That is not hostile multi-user isolation. S1 is a separate executable; it is not the credential and not `authorize()`.

`authorize()` decides whether an invocation may **begin**. S1 isolates CLI agents and commands launched inside its workspace. It does not sandbox arbitrary GUI editor processes operating on the host checkout.

Core interfaces (`RuntimePrincipal`, `authorize(actor, tool, target, occurrence, arguments)`, `Decision`, `Capability`, `Authorization`, `SigningKeyProvider`) are **frozen** unless a failing security test proves them wrong. See [SECURITY.md](SECURITY.md).

| Property | Guarantee |
| --- | --- |
| Actor identity | Level 1 `local_trusted` (default) or Level 2 `signed_runtime`. Level 3 federated is not implemented |
| Authorization | Local compiled policy. Credentials are a projection of the grant graph, not a second authority database |
| Trust log | Ed25519 append-only hash chain |
| Sidecar | `127.0.0.1` only |
| Shell inspection | Programs as `bash:<program>`. Authorization is not an OS sandbox |
| Session vs durable | Project policy outranks a chat grant |

**Verdict:** a local trust kernel. Credentials prove who is calling; they do not replace `entities.sqlite`. Revocation is **start-authorized**.

**Not claimed:** multi-user host isolation, S2/S3 sandboxing, in-flight kill, complete privileged-editor bypass proofs for experimental adapters, or autonomous remediation.

## Tests

The 1,224 tests collected on 2026-09-08. If this figure drifts from `pytest --collect-only`, `controlplan release-check --collect-tests` fails.

```bash
python3 -m pytest -q
```

Hosted SaaS is deferred until OSS demand. Runtime authorization never goes through a cloud API.

Architecture: [docs/architecture/README.md](docs/architecture/README.md).
This repository is the canonical OSS tree. Do not copy changes back into a private archive as a second source of truth.
