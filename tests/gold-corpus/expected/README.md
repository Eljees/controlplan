Gold-result records are produced by `controlplan corpus score --write-reports`.

The immutable answer key for each fixture is `python/fastapi/<fixture>/expected.yaml`.
Copying those files here would drift. Score output lands in `reports/gold-corpus/`.
Compare: `controlplan corpus score --all --compare reports/gold-corpus/baseline.json`.
