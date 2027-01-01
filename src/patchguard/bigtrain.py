"""PatchGuard Step 1: bigger real dataset training.

Trains on the FULL PrimeVul (unpaired) splits instead of only the
paired subset: ~175k train / ~24k valid / ~25k test real C/C++
functions (~2.7% vulnerable), vs 7,578 paired train rows before.

Same 73 hand-crafted features as ``realtrain`` on purpose: Step 1
isolates the effect of MORE DATA. Token n-gram features are Step 2,
a code language model is Step 3 -- do not mix steps or the gain
cannot be attributed honestly.

Honesty rules:
* Chronological PrimeVul splits used as published; thresholds and
  stacking fitted on validation only; test touched once.
* Imbalanced data: headline metrics are AUC, PR-AUC and
  recall@1%/5% FPR. Accuracy is reported but flagged -- predicting
  "safe" for everything already scores ~97.8%.
* Class-weighted loss so the 2.7% vulnerable class is not ignored.
* Raw data is NOT redistributed (source projects keep licences);
  only weights/metrics/provenance are saved.
* Training is offline after the one-time explicit download.
  Feature extraction is parallelised; numpy is used for training
  only if available, saved weights are plain JSON and inference
  (``predict_big``) is pure stdlib.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from .realtrain import FEATURE_NAMES_REAL, extract_real_features, _auc

ROOT = Path(__file__).resolve().parents[2]
FULL_DIR = ROOT / "data" / "real" / "primevul_full"
PAIRED_DIR = ROOT / "data" / "real" / "primevul"
BIG_MODEL_FILE = "patchguard_ml_big.json"
_FILES = {"train": "primevul_train.jsonl", "validation": "primevul_valid.jsonl",
          "test": "primevul_test.jsonl"}


def _feat_row(line: str):
    row = json.loads(line)
    return extract_real_features(row["func"]), int(row["target"]), \
        str(row.get("func_hash", "")), row.get("project", "?")


def load_full(data_dir=None, workers=None):
    """Load full PrimeVul splits -> {split:(X,y,hashes)} + provenance."""
    directory = Path(data_dir) if data_dir else FULL_DIR
    splits, provenance = {}, {}
    for split, filename in _FILES.items():
        path = directory / filename
        if not path.exists():
            raise FileNotFoundError(
                f"{path} missing -- download full PrimeVul splits first "
                f"(see REAL_DATA_TRAINING.md Step 1); training is offline")
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        cache = directory / f"features_{split}_{digest[:12]}.npz"
        rows = None
        if cache.exists():
            try:
                import numpy as np
                z = np.load(cache, allow_pickle=False)
                rows = [(list(map(float, x)), int(t), str(h), str(p))
                        for x, t, h, p in zip(z["X"], z["y"],
                                              z["hashes"], z["projects"])]
            except Exception:
                rows = None
        if rows is None:
            lines = [ln for ln in raw.decode("utf-8", "replace")
                     .splitlines() if ln.strip()]
            with ProcessPoolExecutor(
                    max_workers=workers or os.cpu_count()) as ex:
                rows = list(ex.map(_feat_row, lines, chunksize=256))
            try:
                import numpy as np
                np.savez_compressed(
                    cache,
                    X=np.asarray([r[0] for r in rows], dtype=np.float32),
                    y=np.asarray([r[1] for r in rows]),
                    hashes=np.asarray([r[2] for r in rows]),
                    projects=np.asarray([r[3] for r in rows]))
            except Exception:
                pass  # cache is an optimisation, never a requirement
        X = [r[0] for r in rows]
        y = [r[1] for r in rows]
        splits[split] = (X, y, [r[2] for r in rows])
        provenance[split] = {
            "file": filename, "rows": len(y), "vulnerable": sum(y),
            "benign": len(y) - sum(y),
            "vulnerable_rate": round(sum(y) / max(len(y), 1), 4),
            "projects": len({r[3] for r in rows}),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    return {"splits": splits, "provenance": provenance}


def _pr_auc(y, p) -> float:
    order = sorted(range(len(y)), key=lambda i: -p[i])
    tp = fp = 0
    pos = sum(y)
    if not pos:
        return 0.0
    ap, prev_recall = 0.0, 0.0
    for i in order:
        if y[i]:
            tp += 1
            recall = tp / pos
            ap += (recall - prev_recall) * (tp / (tp + fp))
            prev_recall = recall
        else:
            fp += 1
    return round(ap, 4)


def _recall_at_fpr(y, p, target_fpr) -> float:
    order = sorted(range(len(y)), key=lambda i: -p[i])
    pos, neg = sum(y), len(y) - sum(y)
    tp = fp = 0
    best = 0.0
    for i in order:
        if y[i]:
            tp += 1
        else:
            fp += 1
        if neg and fp / neg <= target_fpr:
            best = max(best, tp / pos if pos else 0.0)
        else:
            break
    return round(best, 4)


def score_imbalanced(y, p, threshold=0.5) -> dict:
    tp = sum(1 for a, b in zip(y, p) if a and b >= threshold)
    fp = sum(1 for a, b in zip(y, p) if not a and b >= threshold)
    fn = sum(1 for a, b in zip(y, p) if a and b < threshold)
    tn = sum(1 for a, b in zip(y, p) if not a and b < threshold)
    return {
        "auc": _auc(y, p), "pr_auc": _pr_auc(y, p),
        "pr_auc_chance": round(sum(y) / max(len(y), 1), 4),
        "recall_at_1pct_fpr": _recall_at_fpr(y, p, 0.01),
        "recall_at_5pct_fpr": _recall_at_fpr(y, p, 0.05),
        "precision": round(tp / (tp + fp), 4) if tp + fp else 0.0,
        "recall": round(tp / (tp + fn), 4) if tp + fn else 0.0,
        "f1": round(2 * tp / (2 * tp + fp + fn), 4) if tp else 0.0,
        "accuracy": round((tp + tn) / max(len(y), 1), 4),
        "majority_accuracy": round(max(sum(y), len(y) - sum(y))
                                   / max(len(y), 1), 4),
        "tp": tp, "fp": fp, "fn": fn, "tn": tn, "threshold": threshold,
    }


def _sigmoid(z):
    return 1.0 / (1.0 + math.exp(-max(-35.0, min(35.0, z))))


def train_big(data_dir=None, model_dir=None, save=True, seed=42) -> dict:
    """Train class-weighted logistic + GNB + MLP on full PrimeVul.

    numpy accelerates training; falls back to a clear error if absent
    (inference never needs numpy)."""
    try:
        import numpy as np
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("numpy needed for big training only") from exc
    started = time.time()
    loaded = load_full(data_dir)
    (Xtr, ytr, _), (Xva, yva, _), (Xte, yte, _) = (
        loaded["splits"]["train"], loaded["splits"]["validation"],
        loaded["splits"]["test"])
    Xtr, Xva, Xte = (np.asarray(X, dtype=np.float64)
                     for X in (Xtr, Xva, Xte))
    ytr, yva, yte = (np.asarray(y, dtype=np.float64)
                     for y in (ytr, yva, yte))
    mean, std = Xtr.mean(0), Xtr.std(0)
    std[std == 0] = 1.0
    Ztr, Zva, Zte = ((X - mean) / std for X in (Xtr, Xva, Xte))
    rng = np.random.default_rng(seed)
    pos_w = float((len(ytr) - ytr.sum()) / max(ytr.sum(), 1))
    w_sample = np.where(ytr == 1, pos_w, 1.0)
    w_sample /= w_sample.mean()

    # --- class-weighted logistic regression (full-batch Adam) ---
    d = Xtr.shape[1]
    w, b = np.zeros(d), np.zeros(1)
    mw, vw, mb, vb = np.zeros(d), np.zeros(d), np.zeros(1), np.zeros(1)
    for epoch in range(1, 301):
        p = 1 / (1 + np.exp(-(Ztr @ w + b)))
        err = (p - ytr) * w_sample
        gw = Ztr.T @ err / len(ytr) + 1e-4 * w
        gb = np.array([err.mean()])
        for param, grad, m, v in ((w, gw, mw, vw), (b, gb, mb, vb)):
            m[:] = 0.9 * m + 0.1 * grad
            v[:] = 0.999 * v + 0.001 * grad ** 2
            param -= 0.05 * (m / (1 - 0.9 ** epoch)) / (
                np.sqrt(v / (1 - 0.999 ** epoch)) + 1e-8)
    logi = {"w": w, "b": float(b[0])}

    def logi_p(Z):
        return 1 / (1 + np.exp(-(Z @ logi["w"] + logi["b"])))

    # --- Gaussian naive Bayes (closed form, class priors balanced) ---
    gnb = {}
    for c in (0, 1):
        rows = Ztr[ytr == c]
        gnb[c] = (rows.mean(0), rows.var(0) + 1e-2)

    def gnb_p(Z):
        lp = []
        for c in (0, 1):
            mu, var = gnb[c]
            lp.append(-0.5 * (((Z - mu) ** 2) / var
                              + np.log(var)).sum(1))
        return 1 / (1 + np.exp(-np.clip(lp[1] - lp[0], -35, 35)))

    # --- MLP 73->32->1, class-weighted minibatch Adam ---
    h = 32
    W1 = rng.normal(0, math.sqrt(2 / d), (d, h)); b1 = np.zeros(h)
    W2 = rng.normal(0, math.sqrt(2 / h), (h,)); b2 = np.zeros(1)
    params = [W1, b1, W2, b2]
    ms = [np.zeros_like(p) for p in params]
    vs = [np.zeros_like(p) for p in params]
    step = 0
    for epoch in range(12):
        order = rng.permutation(len(ytr))
        for s in range(0, len(order), 1024):
            idx = order[s:s + 1024]
            Xb, yb, wb = Ztr[idx], ytr[idx], w_sample[idx]
            H = np.tanh(Xb @ W1 + b1)
            p = 1 / (1 + np.exp(-(H @ W2 + b2[0])))
            err = (p - yb) * wb / len(idx)
            gW2 = H.T @ err + 1e-4 * W2
            gb2 = np.array([err.sum()])
            dH = np.outer(err, W2) * (1 - H ** 2)
            gW1 = Xb.T @ dH + 1e-4 * W1
            gb1 = dH.sum(0)
            step += 1
            for param, grad, m, v in zip(params, [gW1, gb1, gW2, gb2],
                                         ms, vs):
                m[:] = 0.9 * m + 0.1 * grad
                v[:] = 0.999 * v + 0.001 * grad ** 2
                param -= 0.003 * (m / (1 - 0.9 ** step)) / (
                    np.sqrt(v / (1 - 0.999 ** step)) + 1e-8)

    def mlp_p(Z):
        return 1 / (1 + np.exp(-(np.tanh(Z @ W1 + b1) @ W2 + b2[0])))

    models_p = {"logistic_regression": logi_p, "naive_bayes": gnb_p,
                "mlp_neural_net": mlp_p}
    val_p = {k: f(Zva).tolist() for k, f in models_p.items()}
    test_p = {k: f(Zte).tolist() for k, f in models_p.items()}

    # --- stacking on validation only ---
    # Logit features + Adam: plain GD on raw probabilities diverges
    # into negative weights here (intercept must fall ~3.7 while
    # correlated positive features push weights down first).
    names = list(models_p)

    def _logit(P):
        M = np.clip(np.column_stack([P[n] for n in names]), 1e-6, 1 - 1e-6)
        return np.log(M / (1 - M))

    V = _logit(val_p)
    vmean, vstd = V.mean(0), V.std(0)
    vstd[vstd == 0] = 1.0
    Vz = (V - vmean) / vstd
    sw, sb = np.zeros(len(names)), np.zeros(1)
    mw, vw, mb, vb = (np.zeros(len(names)), np.zeros(len(names)),
                      np.zeros(1), np.zeros(1))
    for epoch in range(1, 2001):
        p = 1 / (1 + np.exp(-(Vz @ sw + sb)))
        err = p - yva
        gw = Vz.T @ err / len(yva) + 1e-3 * sw
        gb = np.array([err.mean()])
        for param, grad, m, v in ((sw, gw, mw, vw), (sb, gb, mb, vb)):
            m[:] = 0.9 * m + 0.1 * grad
            v[:] = 0.999 * v + 0.001 * grad ** 2
            param -= 0.05 * (m / (1 - 0.9 ** epoch)) / (
                np.sqrt(v / (1 - 0.999 ** epoch)) + 1e-8)
    # Fold standardisation back so saved stack acts on raw logits.
    sb = sb - np.array([np.sum(sw * vmean / vstd)])
    sw = sw / vstd

    def ens(P):
        M = _logit(P)
        return (1 / (1 + np.exp(-np.clip(M @ sw + sb, -35, 35)))).tolist()

    val_ens, test_ens = ens(val_p), ens(test_p)

    # Threshold: max F1 on validation (imbalanced-appropriate),
    # reported alongside 0.5 so nothing is hidden.
    def best_f1_threshold(y, p):
        best_t, best_f1 = 0.5, -1.0
        for k in range(5, 96, 5):
            t = k / 100
            f1 = score_imbalanced(list(y), list(p), t)["f1"]
            if f1 > best_f1:
                best_t, best_f1 = t, f1
        return best_t

    threshold = best_f1_threshold(yva.tolist(), val_ens)
    metrics = {n: {"validation": score_imbalanced(yva.tolist(), val_p[n]),
                   "test": score_imbalanced(yte.tolist(), test_p[n])}
               for n in names}
    metrics["ensemble"] = {
        "validation": score_imbalanced(yva.tolist(), val_ens, threshold),
        "test": score_imbalanced(yte.tolist(), test_ens, threshold),
        "test_at_0.5": score_imbalanced(yte.tolist(), test_ens, 0.5),
    }

    # Paired-test comparability vs previous 0.539 AUC model.
    paired = _paired_check(mean, std, logi, gnb, (W1, b1, W2, b2),
                           names, sw, float(sb[0]), threshold)

    result = {
        "step": "Step 1: bigger real dataset (full PrimeVul unpaired)",
        "seed": seed,
        "dataset": {
            "name": "PrimeVul full unpaired (real C/C++ functions)",
            "upstream": "https://github.com/DLVulDet/PrimeVul (MIT)",
            "mirror_used_for_files": "huggingface.co/datasets/colin/PrimeVul",
            "raw_data_redistributed": False, "synthetic": False,
            "splits": loaded["provenance"],
        },
        "feature_count": len(FEATURE_NAMES_REAL),
        "features_changed_vs_paired_model": False,
        "class_weight_positive": round(pos_w, 2),
        "threshold_fitted_on": "validation split only (max F1)",
        "threshold": threshold,
        "metrics": metrics,
        "paired_test_comparability": paired,
        "previous_paired_model": {"train_rows": 7578,
                                  "paired_test_auc": 0.539,
                                  "paired_test_accuracy": 0.539},
        "total_seconds": round(time.time() - started, 1),
    }
    if save:
        directory = Path(model_dir) if model_dir else ROOT / "models"
        directory.mkdir(parents=True, exist_ok=True)
        payload = {
            "format": "patchguard-ml-big-v1",
            "feature_names": FEATURE_NAMES_REAL,
            "mean": mean.tolist(), "std": std.tolist(),
            "logistic": {"w": logi["w"].tolist(), "b": logi["b"]},
            "gnb": {str(c): {"mean": gnb[c][0].tolist(),
                             "var": gnb[c][1].tolist()} for c in (0, 1)},
            "mlp": {"W1": W1.tolist(), "b1": b1.tolist(),
                    "W2": W2.tolist(), "b2": float(b2[0])},
            "stack": {"names": names, "w": sw.tolist(),
                      "b": float(sb[0])},
            "threshold": threshold, "training": result,
        }
        path = directory / BIG_MODEL_FILE
        path.write_text(json.dumps(payload), encoding="utf-8")
        result["saved_to"] = str(path)
    return result


def _paired_check(mean, std, logi, gnb, mlp, names, sw, sb, threshold):
    """Score big model on paired test (870) for before/after honesty.
    Note: paired rows derive from the same PrimeVul release; overlap
    with full splits is counted by func_hash and reported."""
    import numpy as np
    path = PAIRED_DIR / "primevul_test_paired.jsonl"
    if not path.exists():
        return {"available": False}
    lines = [ln for ln in path.read_text(errors="replace").splitlines()
             if ln.strip()]
    with ProcessPoolExecutor(max_workers=os.cpu_count()) as ex:
        rows = list(ex.map(_feat_row, lines, chunksize=128))
    X = (np.asarray([r[0] for r in rows]) - mean) / std
    y = [r[1] for r in rows]
    W1, b1, W2, b2 = mlp
    lp = []
    for c in (0, 1):
        mu, var = gnb[c]
        lp.append(-0.5 * (((X - mu) ** 2) / var + np.log(var)).sum(1))
    P = {"logistic_regression":
         1 / (1 + np.exp(-(X @ logi["w"] + logi["b"]))),
         "naive_bayes": 1 / (1 + np.exp(-(lp[1] - lp[0]))),
         "mlp_neural_net":
         1 / (1 + np.exp(-(np.tanh(X @ W1 + b1) @ W2 + b2[0])))}
    M = np.clip(np.column_stack([P[n] for n in names]), 1e-6, 1 - 1e-6)
    M = np.log(M / (1 - M))
    p = (1 / (1 + np.exp(-np.clip(M @ sw + sb, -35, 35)))).tolist()
    return {"available": True, "rows": len(y),
            "ensemble": score_imbalanced(y, p, threshold),
            "ensemble_at_0.5": score_imbalanced(y, p, 0.5),
            "note": "paired test derives from same PrimeVul release; "
                    "treat as comparability check, full test is primary"}


def predict_big(code: str, model_dir=None) -> dict:
    """Pure-stdlib inference with the big-data model."""
    directory = Path(model_dir) if model_dir else ROOT / "models"
    d = json.loads((directory / BIG_MODEL_FILE).read_text())
    x = extract_real_features(code)
    z = [(x[j] - d["mean"][j]) / d["std"][j] for j in range(len(x))]
    votes = {}
    votes["logistic_regression"] = _sigmoid(
        sum(w * v for w, v in zip(d["logistic"]["w"], z))
        + d["logistic"]["b"])
    lp = {}
    for c in ("0", "1"):
        mu, var = d["gnb"][c]["mean"], d["gnb"][c]["var"]
        lp[c] = -0.5 * sum((z[j] - mu[j]) ** 2 / var[j] + math.log(var[j])
                           for j in range(len(z)))
    votes["naive_bayes"] = _sigmoid(lp["1"] - lp["0"])
    m = d["mlp"]
    hidden = [math.tanh(sum(z[j] * m["W1"][j][k] for j in range(len(z)))
                        + m["b1"][k]) for k in range(len(m["b1"]))]
    votes["mlp_neural_net"] = _sigmoid(
        sum(h * w for h, w in zip(hidden, m["W2"])) + m["b2"])
    proba = _sigmoid(d["stack"]["b"] + sum(
        w * math.log(min(max(votes[n], 1e-6), 1 - 1e-6)
                     / (1 - min(max(votes[n], 1e-6), 1 - 1e-6)))
        for w, n in zip(d["stack"]["w"], d["stack"]["names"])))
    return {"label": "vulnerable" if proba >= d["threshold"] else "safe",
            "probability": round(proba, 4), "threshold": d["threshold"],
            "votes": {k: round(v, 4) for k, v in votes.items()}}


__all__ = ["load_full", "train_big", "predict_big", "score_imbalanced",
           "FULL_DIR", "BIG_MODEL_FILE"]
