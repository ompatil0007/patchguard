# PatchGuard validation — Steps 1-3 (2027-01-02)

Om asked: validate the work is done properly, completely and fully;
fix anything that is not. This is that check, with evidence.

## What was checked

| Check | Result |
|---|---|
| Local tree vs live repo (ompatil0007/patchguard @ 489f77c) | Identical: all 62 files (root 15, src 26, models 6, tests 11, web 3, examples 1) matched by git blob hash before fixes |
| Full test suite (local) | 126/126 pass before fixes |
| Fresh-copy test (no `data/`, no PYTHONPATH — what a clone sees) | **FAILED before fixes**: 124 ran, 1 import error |
| CLI: `--doctor`, `--diff` sample, `--neural3m`, `--token`, `--struct` on a vulnerable C file | All work; scores sane (neural 0.755, token 0.967, struct ensemble 0.677 flag, no abstain) |
| CLI error paths (missing file) | **Tracebacks before fixes** |
| README/doc claims vs model files/metrics | Metrics match `REAL_DATA_TRAINING.md`; test counts and limits were stale |
| Secret scan (keys/tokens/private keys, excluding fixtures/catalog) | Clean; only intentional dummy strings in mlmodels training data |
| Compile all sources | Clean |

## Step-by-step verdict

- **Step 1 (bigger real data):** complete. Full PrimeVul unpaired
  175,797 train, weights shipped, honest metrics (ranking AUC 0.837,
  paired AUC 0.487 — recorded, not hidden). Retrain: `--train-big`.
- **Step 2a (neural3m, 3,000,130 params):** complete. Weights pushed
  and verified live (4,767,917 bytes). Paired AUC 0.531 / pair
  accuracy 0.664. Retrain needs PyTorch (`patchguard[train]`).
- **Step 2b (token features):** complete. 786,433 params, paired
  AUC 0.557 / pair accuracy 0.724 (blend 0.740), stdlib inference.
- **Step 3 (structural + calibrated ensemble):** complete. Paired
  AUC 0.556, pair accuracy 0.738, length-controlled 0.678,
  abstention band, ECE 0.009.
- **Honest ceiling (unchanged):** none of these is a reliable judge.
  They prioritise; the 132-rule deterministic engine decides.

## Gaps found and fixed in this validation

1. `tests/test_bigtrain.py` relied on `PYTHONPATH=src`; a fresh clone
   running plain `python3 -m unittest discover -s tests` errored.
   Fixed with the same path setup every other test module uses.
2. `--token/--struct/--neural3m/--diff` on a missing file printed a
   Python traceback. CLI now returns a friendly JSON error, exit 2;
   missing optional numpy/torch likewise names the install extra.
3. README stale claims: "46 tests" (twice in current sections),
   "reviews diffs, not whole repositories", "no dependencies"
   unqualified, and two different things both called "Step 2"
   (now 2a neural3m / 2b token). Historical v0.3/v0.4 test counts
   left as history.
4. `pyproject.toml` declared no way to install ML deps; added
   `patchguard[ml]` (numpy) and `patchguard[train]` (numpy+torch)
   extras. Version bumped 1.0.0 -> 1.1.0 (selfdrive + steps 1-3).
5. `--doctor` now reports version, shipped model files with sizes,
   and optional-dependency availability (torch currently absent in
   this environment, so retraining neural3m/token here would need
   `pip install 'patchguard[train]'` first — inference unaffected).
6. Added `tests/test_cli_validation.py` (3 regression tests).

## After fixes

- Fresh-copy suite: **129/129 pass**, exit 0, no PYTHONPATH, no data/.
- Replica untouched. Raw PrimeVul data still gitignored, never shipped.
