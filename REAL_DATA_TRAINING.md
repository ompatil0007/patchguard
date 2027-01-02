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

## Step 1 (2027-01-01): bigger real dataset — full PrimeVul unpaired

Same 73 features, only the data changed (one step at a time, so the
gain is attributable). Full PrimeVul chronological splits via
`huggingface.co/datasets/colin/PrimeVul` (upstream MIT; raw data in
gitignored `data/real/primevul_full/`, never redistributed).
Note: the `ussooraj/PrimeVul` mirror was tried first and rejected —
it strips labels (all `score: 0`, conversation format).

| Split | Rows | Vulnerable | Rate | Projects |
|---|---:|---:|---:|---:|
| Train | 175,797 | 4,862 | 2.77% | 631 |
| Validation | 23,948 | 593 | 2.48% | 217 |
| Test | 24,788 | 549 | 2.21% | 220 |

Method: class-weighted (positive ×35.16) logistic regression,
Gaussian naive Bayes, MLP 73→32→1 (numpy training only; saved
weights `models/patchguard_ml_big.json`, inference pure stdlib via
`patchguard.bigtrain.predict_big`), stacking on validation logits
only, threshold = max F1 on validation (0.10). Feature extraction
parallel + cached (`.npz` beside data); first run 400 s, cached
retrain ~30 s. Retrain: `patchguard --train-big` after downloading
`primevul_train/valid/test.jsonl` into `data/real/primevul_full/`.

### Honest results — full test (24,788, imbalanced)

Accuracy is a trap here: all-safe already scores 0.978. Headlines
are AUC / PR-AUC (chance 0.022) / recall at fixed false-alarm rate.

| Model | AUC | PR-AUC | Recall@1%FPR | Recall@5%FPR | P | R | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Logistic | 0.831 | 0.118 | 0.122 | 0.361 | 0.062 | 0.754 | 0.114 |
| Naive Bayes | 0.807 | 0.320 | 0.284 | 0.302 | 0.047 | 0.858 | 0.089 |
| MLP | 0.826 | 0.104 | 0.093 | 0.330 | 0.065 | 0.743 | 0.120 |
| **Ensemble** | **0.837** | **0.115** | **0.102** | **0.368** | **0.144** | **0.301** | **0.195** |

Ensemble confusion at threshold 0.10: TP 165, FP 978, FN 384,
TN 23,261; accuracy 0.945 (below all-safe 0.978 — expected when
actually flagging things).

### The honest catch — paired check got worse, not better

On the paired test (vulnerable vs its own fixed version, 870 rows)
the big model scores AUC **0.487**, below the paired-trained
model's 0.539 and below chance. The 0.837 above is NOT comparable
to 0.539: unpaired benign functions are mostly random project code,
far easier to separate than a function from its own patch, and
project/style confounds inflate ranking. So Step 1 verdict:

- **Improved:** ranking arbitrary functions by vulnerability risk
  (AUC 0.837, PR-AUC 5× chance, catches 37% of vulnerable at 5%
  false-alarm rate) — useful prioritisation signal at scale.
- **Not improved:** telling vulnerable code from its fixed version
  (paired AUC 0.487). More of the same features/data does not fix
  that; precision is still only ~14% at the F1 threshold.
- Still not "reliable" as a judge. Deterministic rules remain the
  verdict; ML prioritises. Next steps, one by one: Step 2 token
  n-gram features, Step 3 code language model / longer training.

## Step 2 (2027-01-01): ~3M-parameter neural model, anti-confusion training

Goal set by Om: a real 3-million-parameter model that does not get
confused between vulnerable code and its fixed version, experimenting
freely with data/features. Datasets were built per channel first:
paired PrimeVul (vulnerable vs own fix) for contrastive learning; a
hard-negative unpaired set (all 4,862 vulnerable from full train +
25,000 same-project benign + 2,720 other-project benign, paired
valid/test functions excluded) for ranking; OWASP Benchmark Python
kept external-only. Architecture (`src/patchguard/neural3m.py`):
hashed token embedding 33,680x64 + positional + residual conv block
+ 73 hand features MLP + direct hashed raw/normalised uni/bigram
linear channel (786,432 buckets) = **3,000,130 trainable
parameters** (571,622 linear buckets non-zero after training).
Weights ship int8-quantised in `models/patchguard_neural3m.json`
(4.8 MB); inference is numpy-only, training needs PyTorch CPU.
Retrain: `patchguard --train-neural3m`; score a file:
`patchguard --neural3m FILE`.

### What the experiments actually showed (paired validation)

| Recipe | Paired AUC | Pair accuracy | Unpaired ranking AUC |
|---|---:|---:|---:|
| Hand-feature ensemble (Step 0) | 0.539* | — | — |
| Big unpaired model (Step 1) | 0.487* | — | 0.837* |
| Token linear, pairwise loss | 0.559 | 0.764 | — |
| Neural bag (2.88M), paired only | 0.540 | 0.523 | — |
| Hybrid, paired only | 0.569 | 0.796 | 0.347 |
| Pointwise unpaired pretrain -> paired FT | 0.495 | 0.446 | 0.784 |
| Same-project pairwise pretrain -> FT | 0.486 | 0.298 | 0.827 |
| **Mixed anti-confusion (shipped)** | **0.533** | **0.694** | **0.697** |

*test split; others validation. The confusion mechanism is now
measured, not guessed: fixed versions are longer (median 219 vs 198
tokens; "shorter = vulnerable" alone = 74-77% pair accuracy, AUC
only ~0.52), while unpaired benign code is mostly short/simple.
Any single-task training learns length/complexity and anti-correlates
on the other task. The shipped recipe therefore mixes paired
contrastive batches with length/project-matched unpaired ranking
batches, length-equalises every training pair (same token count,
same distinct n-gram count), removes explicit length features, and
selects the checkpoint by paired AUC + pair accuracy + unpaired AUC
together. Masked-token pretraining was attempted and abandoned for
CPU cost (an epoch did not finish in ~7 minutes); it is not in the
recipe and no benefit is claimed for it.

### Honest shipped-model results (quantised weights, as saved)

| Split | AUC | Pair accuracy | Length-controlled pair acc. | P / R / F1 |
|---|---:|---:|---:|---|
| Paired validation (960) | 0.533 | 0.694 | 0.610 (205 pairs, \|dlen\|<=10) | 0.549 / 0.371 / 0.443 |
| Paired test (870) | 0.531 | 0.664 | 0.630 (208 pairs, \|dlen\|<=10) | 0.537 / 0.299 / 0.384 |
| Unpaired valid subsample (6,593) | 0.697 | — | — | 0.227 / 0.401 / 0.290 |
| OWASP Benchmark Python (1,230, external) | 0.477 | — | — | — |

Plain meaning: this is the first PatchGuard model that is above
chance on *both* tasks at once -- it no longer systematically calls
the fixed version more vulnerable than the vulnerable one, and it
still ranks arbitrary functions by risk (AUC 0.697 on the unpaired
subsample; not comparable to Step 1's 0.837 on the full test, which
was bought with paired confusion). It is still **not reliable as a
judge**: paired AUC 0.531 is barely above chance, precision is low,
and it does not transfer to Python idiom code (OWASP AUC 0.477 --
the synthetic idiom model remains the right tool there). The
deterministic 132-rule engine remains the verdict; neural3m is a
prioritisation signal. 3M parameters did not buy reliability by
itself -- the gain came from the training data/loss design, and the
next honest gains need data-flow features or a pretrained code
language model, not more parameters.

## Step 2 token features (2027-01-02): paired discrimination improved

Direct hashed token channel as its own model (`src/patchguard/tokenfeat.py`):
raw + normalised token unigrams/bigrams, 786,432 buckets, log-count,
L2-normalised; pairwise ranking loss (vulnerable above its own fix,
weight 3) + pointwise BCE; paired PrimeVul train only; 5-seed weight
averaging; 8 epochs, lr 0.03, sparse L2 1e-5. Hyperparameters,
threshold and blend weight selected on paired validation only
(grid: epochs 5-60, lr 0.01-0.05, pair weight 0-10; binary counts and
trigrams were worse/slower). Retrain: `patchguard --train-token`
(PyTorch CPU); score: `patchguard --token FILE` (stdlib inference).
Weights int8-quantised sparse in `models/patchguard_token.json`
(2.4 MB, 786,433 parameters).

Honest shipped (quantised) results:

| Model | Paired valid AUC / pair acc | Paired test AUC / pair acc | Test pair acc, length-controlled |
|---|---:|---:|---:|
| neural3m (3.0M) | 0.533 / 0.694 | 0.531 / 0.664 | 0.624 (255 pairs) |
| **token (786k)** | **0.568 / 0.758** | **0.557 / 0.724** | **0.659 (255 pairs)** |
| blend 0.95 token + 0.05 neural3m | 0.569 / 0.775 | 0.557 / 0.740 | 0.667 (255 pairs) |

Paired discrimination genuinely improved: test AUC 0.531 -> 0.557,
pair accuracy 0.664 -> 0.724 (blend 0.740), and the gain survives
length control, so it is not only the "fixed is longer" shortcut.

The trade-off is equally real: token-only unpaired ranking AUC is
0.357 on the full-valid subsample -- paired-only training
anti-correlates on arbitrary benign code, the mirror image of
Step 1. Use the token model (or blend) to compare a function against
its patch / prioritise within similar code, NOT to rank arbitrary
functions; neural3m (0.697) and the Step 1 big model (0.837) remain
the ranking signals. Still not a judge: precision ~0.54 at the
validation threshold. Deterministic rules remain the verdict.

## Step 3 structural channel + calibrated ensemble with abstention (2027-01-02)

Next logical reliability step after Step 2 tokens: tokens cannot see
whether a sink is guarded, so a diverse structural/data-flow channel
was added (`src/patchguard/structfeat.py`, 91 features, 92 parameters:
guard-before-sink, unchecked allocation, alloc/free balance, sink vs
safe-API balance, null/bounds-check, deref/arith/cast densities; no
explicit length feature). Pairwise ranking + BCE on paired PrimeVul
train only, 5-seed averaging, numpy training (no PyTorch needed),
stdlib inference. Blend weight (0.80 token / 0.20 structural), Platt
calibration and the abstention band were selected on paired
validation only; test reported once. Retrain: `patchguard
--train-struct`; score: `patchguard --struct FILE`.

Experiments that did NOT help, recorded honestly: structural-only
paired test AUC 0.525 / pair accuracy 0.566 (weak alone, and its
length-controlled pair accuracy is below chance -- it partly learns
complexity); char 3-5-gram hashed model paired test AUC 0.539 / pair
0.729-0.733 but blend weight selected on validation was 1.0 token
(no gain). A pretrained code language model remains the bigger
untried step; it needs a download + heavier CPU/GPU than this
environment, so it was not faked here.

Shipped ensemble results:

| Model | Paired valid AUC / pair acc | Paired test AUC / pair acc | Test pair acc, length-controlled |
|---|---:|---:|---:|
| token (Step 2) | 0.568 / 0.758 | 0.557 / 0.724 | 0.659 (255 pairs) |
| structural alone | 0.532 / 0.565 | 0.525 / 0.566 | 0.447 (255 pairs) |
| **ensemble 0.8 token + 0.2 struct** | **0.566 / 0.769** | **0.556 / 0.738** | **0.678 (255 pairs)** |

Reliability gain is in pair accuracy (+1.4 pts test, +1.9 pts
length-controlled) and in knowing when to abstain, not AUC (flat).
Calibrated selective prediction: abstaining on the middle band
(validation-selected) keeps 62.3% coverage on test at accuracy
0.568 vs 0.538 overall; Brier 0.248, ECE 0.009 -- probabilities are
honestly near 0.5, because the signal is weak. The ensemble still
anti-correlates on unpaired ranking (AUC 0.348 subsample): use it
to compare code against its patch, not to rank arbitrary functions;
neural3m/big remain ranking signals. Still not a judge; the
deterministic rule engine remains the verdict, and abstention hands
uncertain cases to it / a human instead of guessing.

## Step 4 data-flow / taint channel (2027-01-02)

Tokens and sink/guard counts cannot follow a value, so Step 4 adds a
real intra-procedural taint analysis (`src/patchguard/taintfeat.py`):
sources (parameters, argv, recv/read/fgets/scanf/copy_from_user/
getenv), propagation through assignments/aliasing/arithmetic/casts/
deref/index/struct fields/call returns iterated to a fixpoint (kill
on clean reassignment), sanitisers/guards checked on the tainted
variable itself (bounds/NULL/length `if`, clamp/min,
validate/sanitize/check calls), and sinks by category (copy, format,
mem, exec, alloc-size, index/deref, free, return) recorded sanitised
or not at that program point, with the explainable source->sink flow
list printed by `patchguard --taint FILE`. 84 features (85 params,
no length feature; finer density/severity features added after the
first 72-feature version tied on ~half of pairs), pairwise ranking +
BCE on paired PrimeVul train, 5-seed averaging, numpy training,
stdlib inference. Token+structural+taint blend (0.90/0.04/0.06),
Platt calibration and abstention band selected on paired validation
only; test reported once. Retrain: `patchguard --train-taint`.

Honest results -- a marginal gain, not a breakthrough:

| Model | Paired valid AUC / pair acc | Paired test AUC / pair acc | Test pair acc, length-controlled |
|---|---:|---:|---:|
| taint alone | 0.544 / 0.548 | 0.529 / 0.552 | 0.420 (255 pairs) |
| Step 3 ensemble | 0.566 / 0.769 | 0.556 / 0.738 | 0.678 (255 pairs) |
| **Step 4 ensemble** | **0.569 / 0.769** | **0.558 / 0.738** | 0.675 (255 pairs) |

Validation AUC improved (+0.002) and test AUC is +0.001 with pair
accuracy flat; length-controlled pair accuracy is -0.004. Taint alone
is weak and its length-controlled pair accuracy is below chance --
about half of test pairs have identical taint features because the
fix is invisible intra-procedurally (constant change, caller-side or
inter-procedural check), which caps what this channel can see.
Selective prediction: 63.9% coverage at accuracy 0.565 vs 0.541
overall, Brier 0.248, ECE 0.007. Unpaired ranking still
anti-correlates (ensemble AUC 0.353, taint alone 0.411): paired
comparison only; neural3m/big remain ranking signals. The durable
Step 4 value is the explainable unsanitised-flow report for a human,
plus a small diverse channel -- still not a judge; the deterministic
rule engine remains the verdict. Next honest step remains a
pretrained code language model (download + heavier compute) or
inter-procedural analysis, neither faked here.

## Step 5 inter-procedural channel (2027-01-02)

Step 4 taint stops at the function boundary. Step 5
(`src/patchguard/interproc.py`, 53 features / 54 params, no length
feature) crosses it: defined functions get summaries from the taint
engine (parameter -> unsanitised/sanitised sink, guarded, freed,
tainted return) iterated to a fixpoint so summaries propagate
through call chains (A calls B calls sink), and call sites passing
tainted arguments into summarised callees are recorded as
explainable inter-procedural flows. Unknown callees -- the common
PrimeVul case, one function with callees not shown -- are classified
by name semantics (check/validate, copy, alloc, free, exec, format,
input, lock) and the call site analysed: tainted argument position,
out-parameter, return assigned/checked/ignored, error-code test,
callback registration, function-pointer call, recursion,
double-free / use-after-callee-free risk. Pairwise ranking + BCE on
paired PrimeVul train, 5-seed averaging, numpy training, stdlib
inference. 4-way token+structural+taint+inter blend
(0.70/0.20/0.00/0.10 -- validation dropped taint), Platt
calibration and abstention band selected on paired validation only;
test reported once. Retrain: `patchguard --train-inter`; score:
`patchguard --inter FILE` (prints flows). Feature extraction is
slower than earlier channels (~28 ms/function; full retrain ~11 min
CPU in this environment).

Honest results -- small but consistent paired gain:

| Model | Paired valid AUC / pair acc | Paired test AUC / pair acc | Test pair acc, length-controlled |
|---|---:|---:|---:|
| inter alone | 0.522 / 0.610 | 0.529 / 0.602 | 0.510 (255 pairs) |
| Step 4 ensemble | 0.569 / 0.769 | 0.558 / 0.738 | 0.675 (255 pairs) |
| **Step 5 ensemble** | **0.566 / 0.775** | **0.558 / 0.743** | **0.686 (255 pairs)** |

Test pair accuracy +0.5 pts and length-controlled +1.2 pts over
Step 4, AUC flat (+0.001); validation AUC is -0.003 while pair
accuracy is +0.6 pts (blend selected on AUC + pair accuracy).
Inter alone is weak and its length-controlled pair accuracy is
near chance -- on single-function PrimeVul rows there is usually no
callee body to summarise, so the channel mostly sees call-site
semantics; the summary machinery pays off on multi-function files
(real repos), which PrimeVul cannot measure. Selective prediction:
61.0% coverage at accuracy 0.565 vs 0.540 overall, Brier 0.248,
ECE 0.006. Unpaired ranking still anti-correlates (ensemble AUC
0.344, inter alone 0.395): paired comparison only; neural3m/big
remain ranking signals. Still not a judge; the deterministic rule
engine remains the verdict. Next honest step remains a pretrained
code language model (download + heavier compute), not faked here.

## Step 6 pretrained code-model channel (2027-01-02)

Step 5's own closing line named the next honest step: a pretrained
code language model. Step 6 (`src/patchguard/pretrained.py`) uses
`microsoft/codebert-base` (125M parameters, MIT, pretrained on
CodeSearchNet) in INT8 ONNX form (`sekarkrishna/codebert-int8`,
126 MB, MIT derivative, SHA-256 pinned in code), **frozen** -- a
linear probe (pairwise ranking + BCE, Adam minibatch, 3-seed
averaged, variant/L2 selected on paired validation) on its
embeddings, blended into the Step 5 ensemble. No fine-tuning is
claimed: that needs PyTorch/GPU-scale compute this environment
(4 CPU, no torch) does not have. Weights are not in the repo;
`patchguard --download-codebert` fetches them explicitly, then
inference is offline via the `patchguard[pretrained]` extra
(onnxruntime + tokenizers; tokenizers capped <1.0, whose API
changed). First embedding run over the paired splits plus the
unpaired subsample took ~46 minutes CPU and is cached under
`data/pretrained/` (gitignored, resumable); retrain from cache is
seconds. Retrain: `patchguard --train-pretrained`; score:
`patchguard --pretrained FILE`.

Two experiments, both recorded:

1. **Plain head+tail 128 tokens: noise.** PrimeVul functions are
   long (median 970-1,108 CodeBERT tokens per split), so 66% of
   train pairs (65% valid, 69% test) had *identical* embeddings --
   the fix sat in the unseen middle. Best probe (CLS pooler)
   validation AUC 0.506, tie-aware pair accuracy 0.504; test AUC
   0.505 / 0.513. A 0.1-step simplex blend selected pretrained
   weight 0.0. Pair accuracy without tie handling (0.18) is
   meaningless here -- ties counted as misses -- which is why
   tie-aware pair accuracy is reported from this step on.
2. **Sink/guard line selection + head+tail 192:** deterministic
   top-20 relevant lines (keyword-scored, order preserved) before
   truncation. Identical-pair fraction fell to 34% valid / 40%
   test. Mean-pool probe beat CLS and concat on validation
   (AUC 0.521, tie-aware pair 0.546, vs CLS 0.516/0.515, concat
   0.516/0.515); test AUC 0.512, tie-aware pair 0.520. Still weak
   alone, and unpaired ranking AUC 0.499 (chance) on the
   2,093-row subsample.

Blend family: Step 5 ensemble scaled by (1-wp) + wp*pretrained,
wp on a 0.01 grid selected on validation only (the coarse grid
had selected 0.0; wp=0.02 was the validation optimum, AUC
0.5655 -> 0.5656, pair 0.775 -> 0.779):

| Model | Paired valid AUC / pair acc | Paired test AUC / pair acc | Test pair acc, length-controlled |
|---|---:|---:|---:|
| pretrained probe alone | 0.521 / 0.377 (tie-aware 0.546) | 0.512 / 0.322 (tie-aware 0.520) | 0.290 |
| Step 5 ensemble | 0.566 / 0.775 | 0.558 / 0.743 | 0.686 |
| **Step 6 ensemble (wp=0.02)** | **0.566 / 0.779** | **0.558 / 0.752** | **0.706** |

Test AUC is flat, pair accuracy +0.9 pts, length-controlled
+2.0 pts; selective prediction 61.0% coverage at accuracy 0.559
vs 0.541 overall, ECE 0.006. Unpaired ranking still
anti-correlates (ensemble AUC 0.334 subsample): paired comparison
only; neural3m/big remain ranking signals. Plainly: frozen
CodeBERT at a 192-token CPU budget adds a small diverse signal,
not reliability. The durable Step 6 value is the working
pretrained channel + explicit verified download path; the next
real jump remains fine-tuning (or chunk-pooled full-function
embeddings) on heavier compute. Still not a judge; the
deterministic rule engine remains the verdict.
