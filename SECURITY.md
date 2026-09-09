# Security policy

This is a local control-plane and authorization product. Please report vulnerabilities privately.

## How to report

Use [GitHub Security Advisories](https://github.com/controlplan-dev/controlplan/security/advisories/new).

Include:

- Affected command or adapter
- What you expected `authorize()` / intercept / sandbox to do
- What happened instead
- A minimal reproduction (synthetic repo only — no customer graphs or live keys)

Do not file public issues for in-scope vulnerabilities.

## In scope

- Authorization bypass (`authorize()` allows what policy forbids)
- Credential replay / confused-deputy bypass of Level 2
- Scope escape (path, argument constraint, session vs durable)
- STALE policy fail-open
- Adapter bypass that violates **documented** control coverage
- Sandbox escape from the **documented S1** boundary (`agent-sandbox` launched processes)
- Trust-log verification failures (tamper not detected)

## Not a vulnerability / documented limitation

- Cursor or another GUI editor writing directly into the host checkout outside S1
- A permitted shell program performing unrestricted OS effects inside that program
- Level 1 `local_trusted` actor spoofing on the loopback sidecar
- Bearer-token theft until `runtime revoke` or TTL
- An already-running process not being killed on revoke (revocation is start-authorized)
- S2 / S3 protections (Landlock, seccomp, gVisor) — not present
- Install success presented as intercept proof
- An engine that never calls intercept

S1 isolates CLI agents and commands launched inside its workspace. It does not sandbox arbitrary GUI editor processes operating on the host checkout.

## Threat model (local floor)

The current release is a **single-user local** control plane. `agentd` listens on `127.0.0.1` only. Credentials prove caller identity; they do not replace `entities.sqlite`. Grants remain authoritative. `authorize()` stays network-free.
