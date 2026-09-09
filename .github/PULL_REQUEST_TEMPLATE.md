## Summary

<!-- What changed and why. Not a file list. -->

## Zone

- [ ] Open (install, adapter fix, docs, tests, IDE, sandbox platform)
- [ ] Discussed first (link the issue / Discussion)
- [ ] Maintainer-requested kernel / evidence change (link the failing test)

## Test plan

- [ ] `./scripts/dev-setup.sh` or `pip install -e ".[dev]"`
- [ ] Narrow pytest for the change
- [ ] No secrets, tokens, or customer graphs
- [ ] New adapter: `controlplan conformance --adapter <name>` plus docs (install ≠ intercept)

## Architecture

I did not put sandboxing, an LLM, or network I/O in `authorize()`. Credentials still do not replace `entities.sqlite`.
