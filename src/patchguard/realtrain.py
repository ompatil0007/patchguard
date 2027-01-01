"""PatchGuard real-data training — offline, pure stdlib.

Trains the same six model architectures as ``mlmodels`` (logistic
regression, Gaussian naive Bayes, decision tree, random-forest-lite,
MLP, isolation anomaly) plus a stacking ensemble, but on REAL labelled
code instead of the synthetic template dataset:

* Training/validation/test: PrimeVul paired splits — real C/C++
  functions from open-source projects, each vulnerable function paired
  with its fixed version from the CVE fix commit (target 1 = vulnerable
  version, 0 = fixed version).  Upstream project
  https://github.com/DLVulDet/PrimeVul is MIT-licensed; the underlying
  functions come from many open-source projects that retain their own
  licences, so the raw dataset is NOT redistributed with PatchGuard —
  it lives in the gitignored ``data/real/primevul/`` folder and only
  trained weights, metrics and provenance are saved.
* External check only (never trained on): OWASP Benchmark for Python
  v0.1 (GPL-3.0), 1,230 labelled test cases.  Used purely to measure
  cross-domain behaviour; no GPL code is copied into PatchGuard.

Honesty notes (also written into the saved report):
* Paired vulnerable-vs-fixed classification is genuinely hard — the two
  versions often differ by a few lines — so real-data accuracy around
  50-60% is expected for hand-crafted features.  That is the honest
  number; the synthetic model's ~100% only measured template fit.
* Thresholds and the stacking ensemble are fitted on the validation
  split only.  Test metrics are on the untouched PrimeVul test split.
* Training itself makes zero network calls.  Downloading the dataset
  is a separate, explicit, one-time step (see REAL_DATA_TRAINING.md).
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
from pathlib import Path

from . import mlmodels as M

SEED = 42
ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = ROOT / "data" / "real" / "primevul"
DEFAULT_OWASP_DIR = ROOT / "data" / "real" / "BenchmarkPython"
REAL_MODEL_FILE = "patchguard_ml_real.json"
_MAX_CHARS = 40_000  # feature extraction cap; a few functions are huge

# ------------------------------------------------------------ real features
_EXTRA_NAMES = [
    "lines_norm", "avg_line_len_norm", "unsafe_c_api_rate",
    "has_strcpy", "has_gets", "has_sprintf", "has_alloca",
    "alloc_rate", "free_rate", "alloc_free_diff", "deref_rate",
    "array_index_rate", "arithmetic_rate", "cast_rate", "sizeof_rate",
    "bounds_check_rate", "bounds_check_rev_rate", "null_check_rate",
    "cond_compare_rate", "goto_rate", "lock_rate", "refcount_rate",
    "strlen_rate", "format_spec_rate", "int_type_rate", "shift_rate",
    "divmod_rate", "loop_rate", "branch_rate", "call_rate",
    "preprocessor_rate", "comment_ratio", "string_literal_rate",
    "hex_const_rate", "return_rate", "assert_rate", "unchecked_alloc",
    "taint_source_rate", "safe_c_api_rate", "error_word_rate",
    "check_word_rate", "brace_ratio", "incdec_rate", "logic_op_rate",
    "void_rate", "static_rate", "const_rate",
]
FEATURE_NAMES_REAL = M.FEATURE_NAMES + _EXTRA_NAMES

_P = {name: re.compile(pat) for name, pat in {
    "unsafe_c": r"\b(strcpy|strcat|sprintf|vsprintf|gets|scanf|memcpy|memmove|alloca)\b",
    "strcpy": r"\bstrcpy\b", "gets": r"\bgets\s*\(",
    "sprintf": r"\bsprintf\b", "alloca": r"\balloca\b",
    "alloc": r"\b(malloc|calloc|realloc|kmalloc|kzalloc)\b",
    "alloc_any": r"\b(malloc|calloc|realloc|alloca|kmalloc|kzalloc|new)\b",
    "free": r"\b(free|kfree)\b", "free_any": r"\b(free|kfree|delete)\b",
    "deref": r"->", "index": r"\w+\s*\[", "arith": r"[+\-*/%]=?",
    "cast": r"\(\s*(unsigned|signed|int|long|char|void|size_t|uint\w*|int\w*)\s*\*?\s*\)",
    "sizeof": r"\bsizeof\b",
    "bounds": r"\b(size|len|length|capacity|count|limit|max|min)\b\s*(<|>|<=|>=|==)",
    "bounds_rev": r"(<|>|<=|>=)\s*\b(size|len|length|capacity|count|limit|max)\b",
    "null_check": r"==\s*null|!=\s*null|!\s*\w+\s*\)|null\s*==",
    "cond_cmp": r"\bif\s*\([^)]*(==|!=|<|>)", "goto": r"\bgoto\b",
    "lock": r"\b(lock|mutex|spinlock|semaphore)\b",
    "refcount": r"\b(refcount|refcnt|atomic_|kref)\w*",
    "strlen": r"\bstrlen\b", "format": r"%[0-9.]*[sdixf]",
    "int_type": r"\b(uint\d+_t|int\d+_t|size_t|ssize_t|unsigned|signed)\b",
    "shift": r"<<|>>", "divmod": r"[/%]\s*\w",
    "loop": r"\b(for|while)\s*\(", "branch": r"\bif\s*\(",
    "call": r"\w+\s*\(", "preproc": r"(?m)^\s*#",
    "string_lit": r'"[^"]*"', "hex": r"0x[0-9a-f]+",
    "return": r"\breturn\b", "assert": r"\bassert\b",
    "taint": r"\b(recv|read|fread|gets|scanf|argv|getenv|input|request)\b",
    "safe_c": r"\b(memset|bzero|strncpy|strncat|snprintf|strlcpy|strlcat)\b",
    "error_word": r"\b(is_error|err|error|fail|invalid|overflow|underflow)\w*",
    "check_word": r"\b(check|validate|verify|sanitize|bound|clamp)\w*",
    "incdec": r"\+\+|--", "logic": r"&{1,2}|\|{1,2}",
    "void": r"\bvoid\b", "static": r"\bstatic\b", "const": r"\bconst\b",
}.items()}


def extract_real_features(code: str) -> list[float]:
    """Function/file-level features: 26 line-idiom features + 47
    C/C++-aware rates (unsafe APIs, alloc/free balance, bounds/null
    checks, pointer/array/arithmetic density, ...). Deterministic."""
    code = code[:_MAX_CHARS]
    base = M.extract_features(code)
    lines = code.splitlines() or [""]
    nl = max(len(lines), 1)
    low = code.lower()

    def rate(key: str) -> float:
        return min(len(_P[key].findall(low)) / nl * 10.0, 3.0)

    def has(key: str) -> float:
        return 1.0 if _P[key].search(low) else 0.0

    alloc = len(_P["alloc_any"].findall(low))
    free = len(_P["free_any"].findall(low))
    extra = [
        min(nl / 100.0, 3.0), min(len(code) / nl / 80.0, 3.0),
        rate("unsafe_c"), has("strcpy"), has("gets"), has("sprintf"),
        has("alloca"), rate("alloc"), rate("free"),
        max(-1.0, min(1.0, (alloc - free) / max(alloc, 1))),
        rate("deref"), rate("index"), rate("arith"), rate("cast"),
        rate("sizeof"), rate("bounds"), rate("bounds_rev"),
        rate("null_check"), rate("cond_cmp"), rate("goto"), rate("lock"),
        rate("refcount"), rate("strlen"), rate("format"), rate("int_type"),
        rate("shift"), rate("divmod"), rate("loop"), rate("branch"),
        rate("call"), rate("preproc"),
        sum(1 for ln in lines if "//" in ln or "/*" in ln) / nl,
        rate("string_lit"), rate("hex"), rate("return"), rate("assert"),
        1.0 if alloc and not _P["null_check"].search(low) else 0.0,
        rate("taint"), rate("safe_c"), rate("error_word"),
        rate("check_word"), min(code.count("{") / nl, 2.0),
        rate("incdec"), rate("logic"), rate("void"), rate("static"),
        rate("const"),
    ]
    feats = base + extra
    assert len(feats) == len(FEATURE_NAMES_REAL), len(feats)
    return feats


# ------------------------------------------------------------------ loading
_SPLIT_FILES = {"train": "primevul_train_paired.jsonl",
                "validation": "primevul_valid_paired.jsonl",
                "test": "primevul_test_paired.jsonl"}


def load_primevul(data_dir=None) -> dict:
    """Load paired splits -> {split: (X, y, meta)} + provenance."""
    directory = Path(data_dir) if data_dir else DEFAULT_DATA_DIR
    splits, provenance = {}, {}
    for split, filename in _SPLIT_FILES.items():
        path = directory / filename
        if not path.exists():
            raise FileNotFoundError(
                f"{path} missing — download PrimeVul paired splits first "
                f"(see REAL_DATA_TRAINING.md); training itself is offline")
        raw = path.read_bytes()
        X, y, projects, cwes = [], [], set(), set()
        for line in raw.decode("utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            X.append(extract_real_features(row["func"]))
            y.append(int(row["target"]))
            projects.add(row.get("project", "?"))
            cwes.update(row.get("cwe") or [])
        splits[split] = (X, y)
        provenance[split] = {
            "file": filename, "rows": len(y), "vulnerable": sum(y),
            "fixed": len(y) - sum(y), "projects": len(projects),
            "cwe_types": len(cwes),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    return {"splits": splits, "provenance": provenance}


def _best_threshold(y_true, probas) -> float:
    """Threshold maximising Youden's J (TPR-FPR) on validation only.

    Deliberately NOT F1: on balanced weak-signal data F1 is maximised
    by predicting everything vulnerable (F1 0.667, accuracy 0.50),
    which would be a dishonest headline.  Youden's J keeps both
    classes honest."""
    best_t, best_j = 0.5, -2.0
    for k in range(5, 96, 5):
        t = k / 100.0
        m = M._metrics(y_true, [1 if p >= t else 0 for p in probas])
        tpr = m["tp"] / (m["tp"] + m["fn"]) if m["tp"] + m["fn"] else 0.0
        fpr = m["fp"] / (m["fp"] + m["tn"]) if m["fp"] + m["tn"] else 0.0
        if tpr - fpr > best_j:
            best_t, best_j = t, tpr - fpr
    # No meaningful separation on validation -> keep the neutral 0.5
    # instead of a degenerate all-positive threshold.
    return best_t if best_j >= 0.02 else 0.5


def _auc(y_true, probas) -> float:
    """Rank AUC (Mann-Whitney), ties count half."""
    pos = [p for p, y in zip(probas, y_true) if y == 1]
    neg = [p for p, y in zip(probas, y_true) if y == 0]
    if not pos or not neg:
        return 0.0
    order = sorted(zip(probas, y_true))
    ranks, i = {}, 0
    rank_of = [0.0] * len(order)
    while i < len(order):
        j = i
        while j + 1 < len(order) and order[j + 1][0] == order[i][0]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            rank_of[k] = avg
        i = j + 1
    rank_pos = sum(r for r, (_, y) in zip(rank_of, order) if y == 1)
    return round((rank_pos - len(pos) * (len(pos) + 1) / 2.0)
                 / (len(pos) * len(neg)), 4)


def _score(y_true, probas, threshold) -> dict:
    m = M._metrics(y_true, [1 if p >= threshold else 0 for p in probas])
    m["auc"] = _auc(y_true, probas)
    m["threshold"] = threshold
    return m


# ------------------------------------------------------------------ training
def _fresh_models(seed: int) -> dict:
    """Same six architectures as mlmodels, hyperparams sized for
    ~7.5k real functions in pure Python (minutes, not hours)."""
    return {
        "logistic_regression": M.LogisticRegression(epochs=150, lr=0.5),
        "naive_bayes": M.GaussianNaiveBayes(),
        "decision_tree": M.DecisionTree(max_depth=8, min_leaf=10, seed=seed),
        "random_forest_lite": M.RandomForestLite(n_trees=25, max_depth=8,
                                                 seed=seed),
        "mlp_neural_net": M.MLP(hidden=8, epochs=30, lr=0.3, seed=seed),
        "isolation_anomaly": M.IsolationAnomaly(seed=seed),
    }


class RealEnsemble:
    """Six real-trained models + logistic stacking fitted on validation."""

    def __init__(self, models=None, stack_w=None, stack_b=0.0,
                 thresholds=None, metrics=None, seed=SEED):
        self.models = models or {}
        self.stack_w = stack_w or {}
        self.stack_b = stack_b
        self.thresholds = thresholds or {}
        self.metrics = metrics or {}
        self.seed = seed

    def votes(self, code: str) -> dict[str, float]:
        x = extract_real_features(code)
        return {name: round(m.predict_proba_one(x), 4)
                for name, m in self.models.items()}

    def predict(self, code: str) -> dict:
        v = self.votes(code)
        z = self.stack_b + sum(self.stack_w.get(k, 0.0) * p
                               for k, p in v.items())
        proba = M._sigmoid(z)
        threshold = self.thresholds.get("ensemble", 0.5)
        return {"label": "vulnerable" if proba >= threshold else "safe",
                "probability": round(proba, 4), "threshold": threshold,
                "votes": v}

    def to_dict(self) -> dict:
        return {"format": "patchguard-ml-real-v1", "seed": self.seed,
                "feature_names": FEATURE_NAMES_REAL,
                "stack_weights": self.stack_w, "stack_bias": self.stack_b,
                "thresholds": self.thresholds, "metrics": self.metrics,
                "models": {name: m.to_dict()
                           for name, m in self.models.items()}}

    @classmethod
    def from_dict(cls, d: dict) -> "RealEnsemble":
        if d.get("feature_names") != FEATURE_NAMES_REAL:
            raise ValueError("saved real-model feature set does not match code")
        models = {name: M._CLASS_BY_NAME[name].from_dict(state)
                  for name, state in d["models"].items()}
        return cls(models=models, stack_w=d.get("stack_weights", {}),
                   stack_b=d.get("stack_bias", 0.0),
                   thresholds=d.get("thresholds", {}),
                   metrics=d.get("metrics", {}), seed=d.get("seed", SEED))


def train_real(data_dir=None, model_dir=None, seed: int = SEED,
               save: bool = True, owasp_dir=None) -> dict:
    """Train all six models + stacking ensemble on PrimeVul paired data.

    Returns honest metrics: per-model and ensemble validation + test
    (precision/recall/F1/accuracy/AUC/confusion), thresholds fitted on
    validation only, dataset provenance with SHA-256 per split, and —
    when the OWASP Benchmark checkout is present — external cross-domain
    metrics for both the real ensemble and the synthetic baseline.
    """
    started = time.time()
    loaded = load_primevul(data_dir)
    (Xtr, ytr) = loaded["splits"]["train"]
    (Xva, yva) = loaded["splits"]["validation"]
    (Xte, yte) = loaded["splits"]["test"]

    models, val_probas, test_probas, timings = {}, {}, {}, {}
    for name, model in _fresh_models(seed).items():
        t0 = time.time()
        model.fit(Xtr, ytr)
        timings[name] = round(time.time() - t0, 1)
        models[name] = model
        val_probas[name] = [model.predict_proba_one(x) for x in Xva]
        test_probas[name] = [model.predict_proba_one(x) for x in Xte]

    thresholds = {name: _best_threshold(yva, val_probas[name])
                  for name in models}

    # Stacking: logistic regression over validation votes (never test).
    names = list(models)
    stack = M.LogisticRegression(epochs=300, lr=0.5)
    stack.fit([[val_probas[n][i] for n in names] for i in range(len(yva))],
              yva)
    stack_w = {n: stack.w[j] / stack.std[j] for j, n in enumerate(names)}
    stack_b = stack.b - sum(stack.w[j] * stack.mean[j] / stack.std[j]
                            for j in range(len(names)))

    def ensemble_probas(probas_by_model, n):
        return [M._sigmoid(stack_b + sum(stack_w[name]
                                         * probas_by_model[name][i]
                                         for name in names))
                for i in range(n)]

    val_ens = ensemble_probas(val_probas, len(yva))
    test_ens = ensemble_probas(test_probas, len(yte))
    thresholds["ensemble"] = _best_threshold(yva, val_ens)

    metrics = {}
    for name in names:
        metrics[name] = {
            "validation": _score(yva, val_probas[name], thresholds[name]),
            "test": _score(yte, test_probas[name], thresholds[name]),
            "test_at_0.5": _score(yte, test_probas[name], 0.5),
        }
    metrics["ensemble"] = {
        "validation": _score(yva, val_ens, thresholds["ensemble"]),
        "test": _score(yte, test_ens, thresholds["ensemble"]),
        "test_at_0.5": _score(yte, test_ens, 0.5),
    }
    majority = max(sum(yte), len(yte) - sum(yte)) / len(yte)

    ensemble = RealEnsemble(models=models, stack_w=stack_w,
                            stack_b=stack_b, thresholds=thresholds,
                            metrics=metrics, seed=seed)
    result = {
        "seed": seed,
        "dataset": {
            "name": "PrimeVul paired (vulnerable vs fixed C/C++ functions)",
            "upstream": "https://github.com/DLVulDet/PrimeVul (MIT)",
            "mirror_used_for_files": "huggingface.co/datasets/starsofchance/PrimeVul",
            "raw_data_redistributed": False,
            "licence_note": ("Upstream PrimeVul repo is MIT; underlying "
                             "functions retain their source projects' "
                             "licences. Raw data stays in gitignored "
                             "data/real/ and is not shipped."),
            "splits": loaded["provenance"],
            "synthetic": False,
        },
        "feature_count": len(FEATURE_NAMES_REAL),
        "train_seconds_per_model": timings,
        "thresholds_fitted_on": "validation split only",
        "majority_class_test_accuracy": round(majority, 4),
        "metrics": metrics,
        "stack_weights": {k: round(v, 4) for k, v in stack_w.items()},
    }
    owasp = evaluate_owasp(ensemble, owasp_dir)
    if owasp is not None:
        result["external_owasp_benchmark_python"] = owasp
    result["synthetic_baseline_on_primevul_test"] = \
        _synthetic_baseline(data_dir)
    result["total_seconds"] = round(time.time() - started, 1)
    if save:
        directory = Path(model_dir) if model_dir else M.DEFAULT_MODEL_DIR
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / REAL_MODEL_FILE
        payload = ensemble.to_dict()
        payload["training"] = result
        path.write_text(json.dumps(payload), encoding="utf-8")
        result["saved_to"] = str(path)
    return result


def _synthetic_baseline(data_dir=None) -> dict:
    """Existing synthetic-trained ensemble scored on PrimeVul test —
    the honest before/after comparison. Whole function as one 'line'."""
    directory = Path(data_dir) if data_dir else DEFAULT_DATA_DIR
    path = directory / _SPLIT_FILES["test"]
    if not path.exists():
        return {"available": False}
    try:
        synthetic = M.load_models()
    except (OSError, ValueError, KeyError):
        return {"available": False}
    probas, labels = [], []
    for line in path.read_text(errors="replace").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        probas.append(synthetic.predict(row["func"][:_MAX_CHARS])
                      ["probability"])
        labels.append(int(row["target"]))
    return {"available": True,
            "test": _score(labels, probas, 0.5),
            "note": "synthetic template model, threshold 0.5, whole "
                    "function fed as one line — expected near chance"}


def evaluate_owasp(ensemble: RealEnsemble, owasp_dir=None) -> dict | None:
    """External cross-domain check on OWASP Benchmark for Python v0.1.

    GPL-3.0 dataset: evaluation only, never trained on, not copied.
    Returns None when the checkout is absent.
    """
    directory = Path(owasp_dir) if owasp_dir else DEFAULT_OWASP_DIR
    expected = directory / "expectedresults-0.1.csv"
    testcode = directory / "testcode"
    if not expected.exists() or not testcode.is_dir():
        return None
    labels: dict[str, int] = {}
    for line in expected.read_text(errors="replace").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 3:
            labels[parts[0]] = 1 if parts[2].lower() == "true" else 0
    real_probas, syn_probas, y = [], [], []
    try:
        synthetic = M.load_models()
    except (OSError, ValueError, KeyError):
        synthetic = None
    for name, label in sorted(labels.items()):
        path = testcode / f"{name}.py"
        if not path.exists():
            continue
        code = path.read_text(errors="replace")
        real_probas.append(ensemble.predict(code)["probability"])
        if synthetic is not None:
            syn_probas.append(synthetic.predict(code[:_MAX_CHARS])
                              ["probability"])
        y.append(label)
    if not y:
        return None
    out = {
        "dataset": "OWASP Benchmark for Python v0.1 (GPL-3.0, "
                   "evaluation only — never trained on)",
        "cases": len(y), "vulnerable": sum(y), "safe": len(y) - sum(y),
        "real_ensemble": _score(
            y, real_probas, ensemble.thresholds.get("ensemble", 0.5)),
        "real_ensemble_at_0.5": _score(y, real_probas, 0.5),
    }
    if syn_probas:
        out["synthetic_baseline"] = _score(y, syn_probas, 0.5)
    return out


def load_real_models(model_dir=None) -> RealEnsemble:
    directory = Path(model_dir) if model_dir else M.DEFAULT_MODEL_DIR
    path = directory / REAL_MODEL_FILE
    return RealEnsemble.from_dict(
        json.loads(path.read_text(encoding="utf-8")))


__all__ = ["FEATURE_NAMES_REAL", "extract_real_features", "load_primevul",
           "train_real", "evaluate_owasp", "RealEnsemble",
           "load_real_models", "DEFAULT_DATA_DIR", "DEFAULT_OWASP_DIR"]
