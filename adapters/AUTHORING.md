# Adapter authoring

Community extension surface. The kernel stays maintainer-owned. Adapters are how someone can say “I added ControlPlan support for Zed.”

Install success is **not** intercept proof.

## Beta supported vs experimental

| Host | Stance |
| --- | --- |
| Claude Code | Beta supported when fail-closed control passes |
| Cursor | Beta supported when fail-closed control passes |
| Generic MCP / Codex | Beta supported when fail-closed control passes |
| Copilot / Cline / Roo | Experimental |

## Scaffold

From a clone:

```bash
controlplan adapter scaffold zed
controlplan conformance --adapter zed
```

That writes:

```
adapters/zed/hook.py
adapters/zed/README.md
tests/adapter-conformance/zed/README.md
community/adapters/zed.md
```

## Acceptance

A community adapter PR needs:

1. `conformance` rows for that adapter (fail-closed documented)
2. `adapters/<name>/README.md` stating what is CONTROLLED vs host-side
3. Tests under `tests/adapter-conformance/<name>/`
4. No claim that Cursor/GUI host writes are S1-sandboxed

## Rules

- Hooks are stdlib-only. Do not import `control_kernel` from the editor hook process.
- Call `agentd` over loopback. If `agentd` is down, **deny**.
- Never execute the tool inside the adapter.
- Do not put sandboxing or an LLM in `authorize()`.
- New hosts are **discuss first** (`needs design`) unless the issue is already labeled `help wanted`.

S1 isolates CLI agents and commands launched inside its workspace. It does not sandbox arbitrary GUI editor processes operating on the host checkout.
