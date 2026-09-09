# Seed issues

Maintainer helper. Create these on GitHub if they are not already open (`./scripts/seed-github-issues.sh`).

Labels: `good first issue`, `help wanted`, `needs design`, `needs decision`.

## good first issue

1. Add Fedora / RHEL install notes to `community/install.md`
2. Improve `controlplan doctor` error when `bwrap` is missing on Linux
3. Add Arch Linux installation notes to `community/install.md`
4. Add Nix installation instructions to `community/install.md`
5. Add zsh completion for `controlplan`
6. Add fish completion for `controlplan`
7. Improve Cursor reload reminder after `controlplan install --cursor`
8. Add a Django TaskContract example under `community/examples/`
9. Add empty-state copy to the Control Plan VS Code panel
10. Add macOS Lima troubleshooting to `community/install.md`
11. Add JSON output to `controlplan sandbox coverage`
12. Add a GitHub Actions TaskContract quickstart snippet to `community/examples/`
13. Document `controlplan uninstall` on Fedora / RHEL in `community/install.md`
14. Add usage examples to `controlplan status --help`
15. Replace `media/demo.svg` with a recorded 30–60s GIF and point the README at it

## help wanted

1. Homebrew formula for `controlplan`
2. Lima setup reliability on Intel Mac
3. Extra MCP conformance fixture for a second MCP client
4. `doctor --fix` rewrite of a damaged Claude / Cursor hook
5. Control Plan panel error / empty states
6. Windows install notes (explicitly unsupported today — document the gap honestly)

## needs design / needs decision (do not start)

- New workflow packs
- New `authorize()` behavior
- Federation / OAuth
- ControlBench public leaderboard
- S2 / S3 sandbox backends
