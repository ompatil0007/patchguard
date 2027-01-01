# PatchGuard — Real-Data Training Report

Trained 2027-01-01. This replaces "metrics on synthetic templates"
with honest metrics on real labelled code for the ML layer. The
deterministic rule engine is unchanged; the synthetic line-idiom model
(`models/patchguard_ml.json`) is kept for its original job, and the
real-trained function-level ensemble is saved separately as
`models/patchguard_ml_real.json`.

## Datasets (legal basis)

### Trained on: PrimeVul paired splits (real CVE functions)
- Real C/C++ functions from open-source projects; each vulnerable
  function is paired with its fixed version from the CVE fix commit
  (label 1 = vulnerable version, 0 = fixed version).
- Upstream: https://github.com/DLVulDet/PrimeVul — **MIT licence**.
  Files fetched from the Hugging Face mirror
  `starsofchance/PrimeVul` (same paired JSONL filenames).
- The underlying functions come from 545+ open-source projects that
  retain their own licences, so **raw data is not redistributed** with
  PatchGuard: it lives in gitignored `data/real/primevul/` (62 MB).
  Only trained weights, metrics and provenance (with SHA-256 per
  split) are saved in `models/patchguard_ml_real.json`.

| Split | Rows | Vulnerable | Fixed | Projects | CWE types |
|---|---:|---:|---:|---:|---:|
| Train | 7,578 | 3,789 | 3,789 | 545 | 112 |
| Validation | 960 | 480 | 480 | 176 | 63 |
| Test | 870 | 435 | 435 | 143 | 62 |

SHA-256: train `1b2853c0…aaaa`, validation `14516b71…4285`,
test `384758c2…3821` (full hashes in the saved model JSON).

### External check only: OWASP Benchmark for Python v0.1
1,230 labelled cases (452 vulnerable / 778 safe), **GPL-3.0** — used
purely for evaluation, **never trained on**, no code copied.
Checkout in gitignored `data/real/BenchmarkPython/` (commit
`f1291485808b66e20ddb6b01b10dc71b3df8c8ba`).

### Considered and rejected
- CVEfixes (CC BY 4.0 dataset): official v1.0.8 archive is 12.7 GB —
  too large for this pass; a future option.
- DiverseVul / BigVul mirrors: no clear licence on the dataset cards.
- Juliet/SARD (public domain): synthetic test cases, not real code —
  the point of this pass was real data.

## Method (offline, pure stdlib)

```bash
# one-time download (explicit, online), then training is offline:
mkdir -p data/real/primevul
for f in primevul_train_paired primevul_valid_paired primevul_test_paired; do
  curl -L -o data/real/primevul/$f.jsonl \
    https://huggingface.co/datasets/starsofchance/PrimeVul/resolve/main/$f.jsonl
done
PYTHONPATH=src python3 -m patchguard --train-real
```

- 73 function-level features: the 26 line-idiom features plus 47
  C/C++-aware rates (unsafe APIs `strcpy/gets/sprintf/alloca`,
  alloc/free balance, bounds/null checks, pointer/array/arithmetic
  density, casts, `sizeof`, locks, refcounts, taint sources, …).
- Same six architectures as the synthetic model, from scratch:
  logistic regression, Gaussian naive Bayes, decision tree,
  random-forest-lite (25 trees), MLP (8 hidden), isolation anomaly.
- Ensemble = logistic stacking fitted on **validation votes only**.
  Per-model thresholds maximise Youden's J on validation (not F1 —
  on balanced weak-signal data F1 is maximised by predicting
  everything vulnerable, which would be a dishonest headline).
- Test split touched once, for reporting. Total train time ≈ 139 s
  on this VM (feature extraction dominates) — minutes, not hours,
  because these are small hand-crafted-feature models, not a large
  neural network trained on raw code.

## Honest results — PrimeVul paired test (870 functions, balanced)

Majority-class accuracy = 0.500. Paired vulnerable-vs-fixed is
genuinely hard: the two versions often differ by a few lines.

| Model | Precision | Recall | F1 | Accuracy | AUC | Threshold |
|---|---:|---:|---:|---:|---:|---:|
| Logistic regression | 0.521 | 0.492 | 0.506 | 0.520 | 0.539 | 0.50 |
| Naive Bayes | 0.517 | 0.664 | 0.582 | 0.522 | 0.533 | 0.35 |
| Decision tree | 0.525 | 0.467 | 0.494 | 0.522 | 0.521 | 0.50 |
| Random forest lite | 0.528 | 0.497 | 0.512 | 0.526 | 0.529 | 0.50 |
| MLP neural net | 0.500 | 0.540 | 0.519 | 0.500 | 0.506 | 0.50 |
| Isolation anomaly | 0.498 | 0.338 | 0.403 | 0.499 | 0.499 | 0.50 |
| **Stacking ensemble** | **0.544** | **0.481** | **0.510** | **0.539** | **0.539** | 0.50 |

Ensemble confusion: TP 209, FP 175, FN 226, TN 260.
Plain meaning: better than chance (AUC 0.539 vs 0.500), far from
reliable. Hand-crafted features cannot see the actual memory bug in
most pairs — that needs data-flow analysis or a code language model.
Anyone claiming ~95% on this task with features like these is
measuring leakage or templates, not real detection.

## Before/after and cross-domain checks

- **Synthetic model on PrimeVul test:** accuracy 0.499, AUC 0.489,
  recall 0.016 — chance level, as expected. Its ~100% synthetic
  score never meant real-world accuracy.
- **Real ensemble on OWASP Benchmark Python** (never trained on it):
  accuracy 0.595, F1 0.385, AUC 0.574 (TP 156, FP 202, FN 296,
  TN 576; majority-class accuracy there is 0.633, so accuracy alone
  flatters — AUC is the honest comparator).
- **Synthetic model on OWASP Python:** AUC 0.709 — better there,
  because OWASP Python cases are idiom-style (`eval`, SQL string
  building, …) which is exactly what the synthetic features encode.
  Each model is kept for the domain it actually works in.

## What this does and does not change

- PatchGuard's verdicts still come from the deterministic 132-rule
  engine. The ML layer is a prioritisation signal, not the judge.
- `models/patchguard_ml_real.json` (483 KB) holds the real-trained
  weights + full metrics/provenance. Load with
  `patchguard.realtrain.load_real_models()`, predict a whole
  function/file with `.predict(code)`.
- Next honest improvements: train on the full PrimeVul non-paired
  set (~236k functions, imbalanced — needs class weighting and
  faster training), add token n-gram features, or CVEfixes
  (CC BY 4.0) once the 12.7 GB archive is acceptable. Expect gains
  in AUC points, not miracles, without a code LM.
