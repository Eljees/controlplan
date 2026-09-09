# @controlplan/sdk

TypeScript client for the local control floor.

Hot path: **compiled ABox only**. No OWL-RL, no SHACL, no cloud. Ontology validation stays in Python `control_kernel.ontology` and `controlplan ontology validate`.

```ts
import { authorize, interceptRemote, makeId } from "@controlplan/sdk";

const decision = authorize(snapshot, {
  actor: "agent:coder",
  tool: "transfer_funds",
  occurrence: "session:occ-1",
  arguments: { amount: 250, to: "acc_456" },
});

const remote = await interceptRemote("http://127.0.0.1:8745", {
  adapter: "mcp",
  actor: "agent:coder",
  tool: "read_file",
});
```

`snapshot` is `EntityStore.to_compiled()` / `controlplan snapshot`.

The compiled snapshot is Level 1: it trusts the `actor` string you pass. Signed capability credentials (`acp1.`, `AGENTD_TOKEN_FILE`, live-`jti` replay) are verified by Python `agentd` / `control_kernel.credential`, not by this SDK. Bind file/commit join keys are also Python `agentd` (path-like target → file; git HEAD → commit; no invented filename). If you call `interceptRemote`, send the same actor the sidecar will bind from the token. This SDK does not sandbox effects or terminate in-flight tools. Python `agent-sandbox` / `controlplan sandbox` is the S1 containment layer; it is not part of this package.
