# S1 sandbox tests

`test_s1.py` pins the containment package, not `authorize()`.

- `SandboxContract` loads from `contracts/sandbox.yaml`
- `agentd` source must not import `agent_sandbox`
- Live Bubblewrap execute is skipped on macOS (`darwin`); CI Ubuntu installs `bubblewrap`
- Coverage honesty: Claude/Codex CLI can be FULL PROCESS; Cursor is TOOL-LEVEL until it uses the worktree

```bash
python3 -m pytest -q tests/sandbox/test_s1.py
controlplan sandbox coverage
```
