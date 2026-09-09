# Install reproduction

Fresh machine → governed CLI in under five minutes. Docker is not required.

## Automated

GitHub Actions: `.github/workflows/install-repro.yml` (Ubuntu + macOS 14, Python 3.11/3.12).

Local, from a clone:

```bash
./scripts/repro-install.sh --from-checkout
```

That pipx-installs this checkout, then runs `init --yes`, `daemon install`, `install --claude --no-smoke`, `doctor`, and `uninstall` in a temp directory. It does not write a real LaunchAgent unless you unset `AGENTCTL_DAEMON_DRY`.

## Manual matrix

| Environment | Install | Init | agentd | Claude | Verify |
| --- | --- | --- | --- | --- | --- |
| macOS Apple Silicon | | | | | |
| macOS Intel | | | | | |
| Ubuntu x86_64 | | | | | |
| Fresh Python 3.11+ | | | | — | |
| No Docker | | | | | |

Check a cell after you have run the path on that machine. CI covers Ubuntu and macOS 14 automatically.

## Gates

- Median install → READY < 5 minutes
- Manual config-file edits: 0
- Required Docker: no
- Required second terminal: no
- `doctor` can start from a clean `init --yes`
