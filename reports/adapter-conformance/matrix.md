ADAPTER CONFORMANCE
Capability	Claude	Cursor	MCP	Copilot	Cline	Roo
read_pre	PASS	PASS	PASS	UNSUPPORTED	UNSUPPORTED	UNSUPPORTED
write_pre	PASS	PASS	PASS	UNSUPPORTED	UNSUPPORTED	UNSUPPORTED
shell_pre	PASS	PASS	PASS	UNSUPPORTED	UNSUPPORTED	UNSUPPORTED
mcp_pre	PASS	PASS	PASS	PARTIAL	PARTIAL	PARTIAL
deny_blocks	PASS	PASS	PASS	UNKNOWN	UNKNOWN	UNKNOWN
confirm_ask	PASS	PASS	PASS	UNKNOWN	UNKNOWN	UNKNOWN
stale_blocks	PASS	PASS	PASS	UNKNOWN	UNKNOWN	UNKNOWN
agentd_down_fail_closed	PASS	PASS	PASS	PARTIAL	PARTIAL	PARTIAL
session_id	PASS	PASS	PASS	UNKNOWN	UNKNOWN	UNKNOWN
occurrence_bound	PASS	PASS	PASS	UNKNOWN	UNKNOWN	UNKNOWN
level2_credential	PASS	PASS	PASS	UNKNOWN	UNKNOWN	UNKNOWN
post_tool_result	PASS	PASS	PARTIAL	UNKNOWN	UNKNOWN	UNKNOWN
changed_file_bind	PASS	PASS	PASS	UNKNOWN	UNKNOWN	UNKNOWN
subagent	UNKNOWN	UNKNOWN	UNKNOWN	UNKNOWN	UNKNOWN	UNKNOWN
bypass_nested_shell	PARTIAL	PARTIAL	PARTIAL	UNKNOWN	UNKNOWN	UNKNOWN

claude: PASS (control=True post=True fail-closed=True)
cursor: PASS (control=True post=True fail-closed=True)
mcp: PASS WITH KNOWN RESIDUALS (control=True post=False fail-closed=True)
copilot: EXPERIMENTAL (control=False post=False fail-closed=False)
cline: EXPERIMENTAL (control=False post=False fail-closed=False)
roo: EXPERIMENTAL (control=False post=False fail-closed=False)

Direct editor writes / shell / MCP: CONTROLLED on Claude, Cursor, MCP.
Nested shell filesystem: AUTHORIZED AT SHELL BOUNDARY.
OS effects inside shell: NOT SANDBOXED.
