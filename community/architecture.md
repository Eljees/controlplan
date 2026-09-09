# Contribution architecture map

A new contributor should be able to pick a directory in ten minutes. The kernel is frozen. Most work belongs beside it. Principles, sandbox, and evidence: [architecture/](architecture/).

## Where to change what

| You want to… | Go here | Do not |
| --- | --- | --- |
| Change permissions / identity / grants | `src/control_kernel/` | Call a network API or an LLM from `authorize()` |
| Add a one-shot CLI command | `src/agentctl/` | Keep a process running inside `controlplan` |
| Change the long-running decision sidecar | `src/agentd/` | Execute the agent or import `agent-sandbox` |
| Add editor / CLI agent integration | `adapters/` | Put authority in the hook |
| Add process containment | `src/agent_sandbox/` | Make sandboxing a grant check |
| Change verification / findings / corpus scoring | `src/agentctl/workflow.py`, `findings.py`, `control_path.py`, `corpus.py` | Store verification state in `entities.sqlite` |
| Change the VS Code / Cursor panel | `extensions/control-plan/` | Join sqlite from TypeScript |
| Add tests | `tests/` | Retune production packs just to pass a fixture |
| Add a Task / Agent / Application contract | `contracts/` | Treat an agent claim as PASS |

## Three programs

```
controlplan        control-plane CLI          one-shot
agentd          authority decision         long-running, never executes the agent
agent-sandbox   effect containment         task-scoped, never becomes authority
```

Four questions stay separate:

1. `controlplan` / TaskContract — what should happen?
2. `agentd` — may this action start?
3. `agent-sandbox` — what can this process physically affect?
4. `verify` — did the intended outcome happen?

## Frozen interfaces

Do not conceptually change `authorize(actor, tool, target, occurrence, arguments)`, `RuntimePrincipal`, `Decision`, `Capability`, `Authorization`, `SigningKeyProvider`, or `policy-state.json` unless a failing security test proves them wrong.

S1 isolates CLI agents and commands launched inside its workspace. It does not sandbox arbitrary GUI editor processes operating on the host checkout.

## Evidence rules (do not invent certainty)

HIGH requires a resolved failing control path (E2) or executable / runtime evidence (E3 / E4). Two heuristics are not a HIGH finding. UNKNOWN on a broken requirement is an honest miss, not a false negative. If a change raises coverage by dropping HIGH precision below 95% or introducing false certainty, reject it.
