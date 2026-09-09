# ControlPlan architecture

ControlPlan is the control plane that makes coding agents prove they finished the job.

Use any coding agent. ControlPlan keeps the task, bounds its authority, observes the work, and independently verifies the result. Agents do not certify their own success.

```
ControlPlan
├── controlplan      user CLI
├── agentd           local decision sidecar
└── agent-sandbox    local containment runner
```

Four questions stay separate:

1. `controlplan` / TaskContract — what should happen?
2. `agentd` — may this action start?
3. `agent-sandbox` — what can this process physically affect?
4. `verify` / `task proof` — did the intended outcome happen?

Contributor map: [../architecture.md](../architecture.md). Principles: [principles.md](principles.md). Sandbox: [sandbox.md](sandbox.md). Evidence: [evidence.md](evidence.md).
