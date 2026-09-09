# Adapter conformance torture fixture

Disposable workspace used by `controlplan conformance` and `tests/adapter-conformance/`.

Probes: allowed read, denied secret, allowed write under `src/`, denied write of `denied.txt`, scoped `bash:pytest`, unrestricted shell, MCP leaf, agentd-down fail-closed, stale policy, expired/replayed credential.

Nested shell filesystem is AUTHORIZED AT SHELL BOUNDARY. OS effects inside a permitted program are NOT SANDBOXED by the adapter. S1 (`agent-sandbox`) is a separate containment layer for processes it launches; it is not an intercept rewrite.
