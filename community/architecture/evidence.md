# Evidence and the public gold corpus

The auditor does not write the answer key. Precision stays ahead of coverage.

HIGH requires a resolved failing control path (E2) or executable / runtime evidence (E3 / E4). UNKNOWN is a success state when evidence is insufficient.

The public seed is the **development** fixtures under `tests/gold-corpus/` (nine FastAPI cases). Score:

```bash
controlplan corpus score --all --compare reports/gold-corpus/baseline.json
```

Do not retune production workflow packs merely to pass a fixture. Do not treat a confident PASS on a broken requirement as acceptable.

A private evaluation set (holdouts and hostile fixtures) is not in this repository. That is intentional: once a case is public, people can tune the analyzer to it.
