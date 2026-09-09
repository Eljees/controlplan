# Support

ControlPlan is a local CLI. There is no hosted account and no support inbox that sees your repo.

## First checks

```bash
controlplan doctor --fix --yes
controlplan status
controlplan daemon status
```

If an adapter was just installed, reload the editor (Claude Code: new session; Cursor / VS Code: reload window).

## Where to ask

| Kind | Where |
| --- | --- |
| How do I… / what does this mean? | [Discussions · Q&A](https://github.com/controlplan-dev/controlplan/discussions) |
| I think intercept or verify is wrong | [Bug report](https://github.com/controlplan-dev/controlplan/issues/new?template=bug.yml) |
| HIGH finding looks wrong | [Finding false positive](https://github.com/controlplan-dev/controlplan/issues/new?template=finding-false-positive.yml) |
| New editor / agent support | [Adapter request](https://github.com/controlplan-dev/controlplan/issues/new?template=adapter.yml) then discuss — do not start a major adapter without agreement |
| Security | [SECURITY.md](SECURITY.md) — private report only |

Do not paste credentials, `acp1.` tokens, grant graphs, or customer source into issues.

## What we do not support yet

Hosted control plane, fleet, OAuth / SSO, Windows as a first-class install target, S2/S3 sandbox, or making every experimental adapter equivalent to Claude / Cursor / MCP.
