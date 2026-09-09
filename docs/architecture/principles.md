# Frozen contracts

These are the public contracts a contributor needs. Do not conceptually change them unless a failing security test proves them wrong.

## Credentials are not authority

A runtime credential (`acp1.` token) proves **who is calling**. It is a projection of the grant graph. It does not replace `entities.sqlite`. Revoke the grant and a still-unexpired token denies. Revocation is **start-authorized**: already-running tools are not killed.

## agentd decides; it does not execute

`agentd` is the local decision sidecar. HTTP intercept never takes an `execute` callable. The sidecar answers ALLOW / DENY / CONFIRM. It does not run the agent.

## Claims cannot mint grants

`claims.sqlite` is untrusted inference. Only the canonical graph in `entities.sqlite` may mint authority. An agent saying COMPLETE is a claim, not `verify` PASS.

## authorize() stays network-free

`authorize(actor, tool, target, occurrence, arguments)` reads compiled in-memory policy only. No LLM. No network. Incomplete reverse-why is deny.

## Sandbox containment is separate

`authorize()` decides whether an invocation may **begin**. S1 `agent-sandbox` isolates CLI agents and commands launched inside its workspace. It does not sandbox arbitrary GUI editor processes operating on the host checkout. S1 is not a second grant database.

## UNKNOWN is not FAIL

HIGH requires a resolved failing control path (E2) or executable / runtime evidence (E3 / E4). Two heuristics are not a HIGH finding. UNKNOWN on a broken requirement is an honest miss, not a false negative. Do not invent certainty to raise coverage.
