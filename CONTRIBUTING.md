# Contributing

Thanks for wanting to help. The useful work now is install quality, adapters, docs, tests, and platform coverage — not new kernel concepts.

Read this, then [community/architecture.md](community/architecture.md). New adapters: [adapters/AUTHORING.md](adapters/AUTHORING.md).

## Ways to contribute

- Fix a [good first issue](https://github.com/controlplan-dev/controlplan/labels/good%20first%20issue)
- Take a [help wanted](https://github.com/controlplan-dev/controlplan/labels/help%20wanted) item you can own (Homebrew, Lima, a community adapter, a framework example)
- Improve doctor / install / docs / completions
- Add an adapter via `controlplan adapter scaffold` and `controlplan conformance --adapter <name>`
- Report a HIGH finding that was wrong ([finding form](.github/ISSUE_TEMPLATE/finding-false-positive.yml))

Do not open a PR that changes `authorize()`, identity semantics, or epistemic rules unless a failing security test already proves them wrong and a maintainer asked for the change.

## One-command developer setup

Python 3.11+ on the host. From a clone of this repo:

```bash
./scripts/dev-setup.sh
```

That creates `.venv`, installs `.[dev]`, and puts `controlplan`, `agentd`, and `agent-sandbox` on PATH for that venv. Then:

```bash
source .venv/bin/activate
python3 -m pytest -q tests/cli/test_onboard.py tests/cli/test_adapter_scaffold.py
controlplan --help
```

Users should not clone. They install with pipx or uv (see the README). This path is for contributors.

## Contribution zones

### Open for contributions

Installer and platform notes, adapter improvements, docs and examples, IDE UX, test coverage, sandbox platform support, conformance cases, and bug fixes that do not change kernel semantics.

### Discuss first

New adapters, a new `SandboxBackend`, new workflow packs, new evidence extractors, and TaskContract extensions. Open a Discussion or an issue labeled `needs design` before writing the PR.

### Maintainer design only

`authorize()`, `RuntimePrincipal`, `Decision`, `Capability` / `Authorization` semantics, `policy-state.json` projection, `SigningKeyProvider` contracts, and epistemic boundaries (when we say HIGH vs UNKNOWN). Credentials identify a runtime; they do not replace `entities.sqlite`. Grants stay authoritative.

A PR that “improves `authorize()` by calling an LLM” will be closed.

## Review expectations

- Tests for the behavior you changed. Prefer a narrow pytest file over a full-suite story.
- No secrets, customer graphs, or real signing keys.
- Architecture for contributors: [docs/architecture/README.md](docs/architecture/README.md).
- - New adapters must document coverage and must not treat install-success as intercept proof.

## Getting help

Questions: [GitHub Discussions](https://github.com/controlplan-dev/controlplan/discussions).
Security: [SECURITY.md](SECURITY.md).
Usage problems: [SUPPORT.md](SUPPORT.md).
