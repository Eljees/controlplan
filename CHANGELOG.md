# Changelog

All notable user-facing changes live here. Version numbers follow the installed distribution `controlplan` (`controlplan` / `agentd` / `agent-sandbox` commands).

## 0.1.0-beta — unreleased

First public beta cut of the local agent control plane.

### Added

- pipx / uv-tool install path (`controlplan` distribution)
- `controlplan daemon` user service (LaunchAgent / systemd --user)
- `controlplan init --yes`, `install --claude` credential mint + smoke, `doctor --fix`, `uninstall`, `status`, `quickstart`
- Evidence Model v1 control-path resolution (`agentctl.control_path`)
- Adapter scaffold: `controlplan adapter scaffold` and `conformance --adapter`
- Community health files: CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, SUPPORT, ROADMAP, issue forms

### Security

- S1 sandbox remains optional and is not a GUI-editor jail
- Public threat-model limits are in SECURITY.md

### Frozen

- `authorize()`, `RuntimePrincipal`, `Decision`, Capability / Authorization semantics, `policy-state.json`, `SigningKeyProvider`
