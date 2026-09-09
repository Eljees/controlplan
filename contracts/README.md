# How to write a TaskContract

**Current as of 2026-09-08.** `init --demo` still seeds `agent:coder` + `capability:files` and `agent:billing` + `capability:customer.read`. Runtime grants live in `.controlplan`, not in these YAML files. A TaskContract is intent; it is not a grant and not a credential. YAML may declare `draft` or `active` only. `passed` comes from `verify`, never from the file or from `task claim`. After verify: `controlplan task proof` (completion report) and `controlplan task remaining` (FIX REMAINING send-back). Live inspect of a required item or file: `controlplan explain --requirement` / `--file`. Design decisions: `controlplan dec record|list|show`. Local completion rates: `controlplan task rates` (workspace) and `controlplan task scoreboard` (per `assigned_agent`).

A TaskContract is the **intent** for one piece of work. The agent does not get to mark it done. `controlplan verify` checks required evidence (usually your pytest suite) and prints `PASS`, `PARTIAL`, `FAIL`, or `UNKNOWN`.

This folder also has:

| File | What it is |
| --- | --- |
| `task.yaml` | Starter TaskContract for this repo. First-hour `verify` uses it. |
| `agent.yaml` | Desired agent authority (who may use which tools). |
| `application.yaml` | Which app surfaces and workflows an agent may change. |
| `sandbox.yaml` | S1 containment profile. Not a grant. `controlplan sandbox plan` |

Copy `task.yaml` when you start a new task. Do not edit it in place to mean something else — a new task is a new file (or a new `metadata.id`). Conversation does not silently mutate the last contract.

## Minimal file

```yaml
apiVersion: controlplan.io/v1
kind: TaskContract
metadata:
  id: task:your-task-name
spec:
  assigned_to:
    agent: coder
  objective: one sentence of what must be true when you are done
  required:
    - first behavior that must hold
    - second behavior that must hold
  optional:
    - nice to have
  forbidden:
    - something that must never become true
  required_evidence:
    - pytest
  completion:
    all_required: true
  tests:
    "first behavior that must hold":
      - tests/test_your_suite.py::test_first_behavior
    "second behavior that must hold":
      - tests/test_your_suite.py::test_second_behavior
```

Replace those node ids with tests that exist in **your** repo. `controlplan validate` on the new file fails if `spec.required` is empty.

## Fields

| Field | Required | Meaning |
| --- | --- | --- |
| `metadata.id` | yes | Stable id, usually `task:…`. |
| `spec.objective` | yes | Human-readable intent. Not scored. |
| `spec.assigned_to.agent` | no | Who this is for (`coder` matches `--demo`). Stored as `agent:coder`. |
| `spec.required` | yes | Behaviors that must be evidenced `true`. |
| `spec.optional` | no | Not scored. Notes only. |
| `spec.forbidden` | no | If evidence for a forbidden item is `true`, result is `FAIL`. |
| `spec.required_evidence` | no | What you intend to collect (`pytest`, `static-analysis`, …). |
| `spec.occurrence` | no | Chat/session this intent is bound to. |
| `spec.version` | no | Declared file version. Runtime version lives in `records.sqlite` and increments on material edits. |
| `spec.status` | no | File may declare `draft` or `active` only. Default `active`. |
| `spec.baseline` | no | Starting observation. Not scored. |
| `spec.constraints` | no | Intent notes (e.g. `critical_not_averaged`). Not grant constraints. |
| `spec.completion.all_required` | no | Document that every required item must hold. |
| `spec.tests` | for `--tests` | Map each required string to pytest node id(s). |

Requirement strings are matched **exactly** as written. The key in `spec.tests` must be the same text as the item in `required` (or `forbidden`).

## How verify scores it

```bash
controlplan verify --tests . --contract contracts/your-task.yaml --no-audit
```

`--tests .` runs **that repo’s** pytest. `--no-audit` skips a full-tree finding scan.

1. If `spec.tests` lists node ids, only those tests run.
2. A required item is `true` only if every mapped test passed.
3. It is `false` if any mapped test failed or errored.
4. It is unknown (`null`) if no mapped test ran. Then the result cannot be `PASS`.
5. If you omit `spec.tests`, verify falls back to name matching: `token single-use` looks for `test_token_single_use`. Prefer explicit `spec.tests`.

Outcomes:

| Result | When |
| --- | --- |
| `PASS` | Every required item is `true`, and no forbidden item is `true`. |
| `PARTIAL` | Some required items are `true`, some unknown or non-critical failures. |
| `FAIL` | A required item failed, or a **critical** required item failed, or a forbidden item is `true`. |
| `UNKNOWN` | Nothing required was evidenced. |

These phrases in a required item are treated as critical (a miss is `FAIL`, not `PARTIAL`): `existing sessions revoked`, `session revocation`, `tenant isolation`, `token single-use`.

The agent saying “done” is not an input. `controlplan task claim --actor agent:coder` records `agent_claimed_complete` as a claim. `verify` still has to produce `passed`. `controlplan task proof` prints the independent completion report (`MERGE` only when verify is PASS). `controlplan task remaining` prints a `FIX REMAINING` send-back with failed/unknown requirements and “do not modify already passing requirements.”

Runtime states in `.controlplan/records.sqlite`: `draft` → `active` → `changed` | `agent_claimed_complete` → `verifying` → `passed` | `partial` | `failed` | `unknown`. Editing required/forbidden/objective after activate bumps version and sets `changed`.

```bash
controlplan task status --contract contracts/task.yaml
controlplan task activate --contract contracts/your-draft.yaml
controlplan task claim --contract contracts/task.yaml --actor agent:coder
controlplan task proof --contract contracts/task.yaml
controlplan task remaining --contract contracts/task.yaml
controlplan task rates
controlplan task scoreboard
controlplan explain --requirement "existing sessions revoked"
controlplan watch --changes
controlplan dec list
```

## Starter contract in this repo

`task.yaml` maps three kernel tests. On a fresh clone:

```bash
controlplan validate contracts/task.yaml
controlplan verify --tests . --contract contracts/task.yaml --no-audit
```

Expect `result: PASS` and exit `0`.

For **your** application, copy `task.yaml`, change `metadata.id`, `objective`, `required`, and point `spec.tests` at pytest node ids that exist in that repo.

The in-repo password-reset fixture (`tests/fixtures/contracts/task-password-reset.yaml` + `verify --app`) is a broken demo. It is supposed to `FAIL`. Do not use `--app` unless the target implements that fixture interface.

## Other contracts in this folder

**Agent contract** (`agent.yaml`) — desired authority for `agent:billing` (`capability:customer.read`). `init --demo` creates that agent and grant (plus coder/files). Runtime grants still live in `.controlplan`. Compare with:

```bash
controlplan get capabilities
controlplan get grants
controlplan reconcile contracts/agent.yaml
```

**Application contract** (`application.yaml`) — surfaces, workflows, constraints. Compare with:

```bash
controlplan reconcile contracts/application.yaml
controlplan graph --app tests/fixtures/vibe_app
controlplan workflow --app tests/fixtures/vibe_app
controlplan workflow --name password-reset --app tests/fixtures/vibe_app
controlplan workflow --name session-lifecycle --app tests/fixtures/vibe_app
controlplan workflow --name tenant-isolation --app tests/fixtures/vibe_app
```

Named packs (`auth-lifecycle`, `tenant-isolation`, `privilege-boundary`, `password-reset`, `session-lifecycle`) print Expected / Observed / RESULT. Missing methods are UNKNOWN. Unknown `--name` values fail closed. New packs are frozen until finding precision meets the launch bar.

## SandboxContract (containment, not authority)

`sandbox.yaml` is an operational profile for S1 workspace isolation. It is **not** an EntityStore grant and not an `authorize()` input.

```bash
controlplan sandbox plan --task task:example
controlplan sandbox coverage
agent-sandbox plan --task task:example
```

Default: isolated git worktree, host home hidden, network deny, no inherited environment, no secrets. Bubblewrap on Linux; Lima on macOS runs the same Linux backend. Claude/Codex CLIs can be FULL PROCESS; Cursor remains TOOL-LEVEL / WORKSPACE-LEVEL until the IDE uses the sandboxed worktree.

