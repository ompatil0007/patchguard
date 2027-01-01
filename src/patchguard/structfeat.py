"""PatchGuard Step 3: structural/data-flow features + calibrated ensemble.

Step 2 token n-grams improved paired discrimination (test AUC 0.557,
pair accuracy 0.724) but tokens alone cannot see *whether a sink is
guarded*. This module adds a small structural channel -- sink/safe-API
balance, guard-before-sink, unchecked allocation, alloc/free balance,
null/bounds-check density, deref/arith/cast densities (91 features,
no explicit length feature) -- trained with pairwise ranking + BCE on
paired PrimeVul train only, numpy-only training, stdlib inference.

Reliability step, honestly: the structural model alone is weak
(paired AUC ~0.53). Its value is as a diverse second opinion blended
with the token model (blend weight + Platt calibration + abstention
band all selected on paired validation only), plus selective
prediction: when the calibrated ensemble is unsure it abstains and
the deterministic rule engine / human decides, instead of pretending
a coin-flip score is a verdict. Char n-gram and structural-only
experiments that did not help are recorded in REAL_DATA_TRAINING.md.
"""
from __future__ import annotations

import json
import math
import re
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAIRED_DIR = ROOT / "data" / "real" / "primevul"
FULL_DIR = ROOT / "data" / "real" / "primevul_full"
MODEL_FILE = "patchguard_struct.json"

_SINKS = ["strcpy", "strcat", "sprintf", "vsprintf", "gets", "memcpy",
          "memmove", "alloca", "scanf", "sscanf", "fscanf", "system",
          "popen", "exec", "eval"]
_SAFE = ["strncpy", "strncat", "snprintf", "vsnprintf", "fgets",
         "memcpy_s", "strlcpy", "strlcat"]
_ALLOC = ["malloc", "calloc", "realloc", "new ", "kmalloc", "kzalloc",
          "vmalloc"]
_GUARD = [r"if\s*\([^)]*(==|!=|<=|>=|<|>)", r"if\s*\(\s*!",
          r"if\s*\([^)]*NULL", r"if\s*\([^)]*nullptr", r"assert\s*\(",
          r"BUG_ON", r"WARN_ON", r"IS_ERR", r"unlikely\s*\("]
_DENSITY = ["sizeof", "strlen", "strnlen", "memset", "memcmp", "strcmp",
            "strncmp", "lock", "unlock", "mutex", "spinlock",
            "refcount", "kref", "get_", "put_", "copy_from_user",
            "copy_to_user", "access_ok", "range", "bounds", "overflow",
            "checked", "validate", "sanitize", "escape", "encode",
            "decode", "parse", "length", "size", "count", "capacity",
            "limit", "max", "min"]


def structural_features(code: str) -> list[float]:
    """91 structural features; no raw length (length is a shortcut)."""
    c = re.sub(r"//[^\n]*|/\*.*?\*/", " ", code, flags=re.S)
    lines = c.splitlines() or [""]
    nl = max(len(lines), 1)
    low = c.lower()

    def cnt(pats):
        return sum(low.count(p) for p in pats)

    def rcnt(pats):
        return sum(len(re.findall(p, c)) for p in pats)

    sinks, safe, alloc = cnt(_SINKS), cnt(_SAFE), cnt(_ALLOC)
    frees = low.count("free(") + low.count("kfree")
    guards = rcnt(_GUARD)
    checks = len(re.findall(r"if\s*\(", c))
    sink_lines = [i for i, l in enumerate(lines)
                  if any(s in l.lower() for s in _SINKS)]
    guard_lines = [i for i, l in enumerate(lines)
                   if re.search(r"\bif\s*\(|assert|BUG_ON|IS_ERR", l)]
    guarded = sum(1 for s in sink_lines
                  if any(g < s for g in guard_lines))
    deref = len(re.findall(r"\*\s*[A-Za-z_]|->[A-Za-z_]|\[[^\]]+\]", c))
    arith = len(re.findall(r"[+\-*/%]=?|<<|>>", c))
    casts = len(re.findall(
        r"\(\s*(?:unsigned\s+|signed\s+)?(?:char|short|int|long|size_t|"
        r"void|uint\d+_t|int\d+_t)\s*\*?\s*\)", c))
    returns = len(re.findall(r"\breturn\b", c))
    err_ret = len(re.findall(r"return\s+(?:-|NULL|nullptr|EINVAL|ENOMEM|ERR)", c))
    goto = len(re.findall(r"\bgoto\b", c))
    labels = len(re.findall(r"^\s*\w+:", c, flags=re.M))
    loops = len(re.findall(r"\b(?:for|while|do)\b", c))
    ptr = len(re.findall(r"\*", c))
    addr = len(re.findall(r"&\w", c))
    idx = len(re.findall(r"\[[^\]]*[+\-][^\]]*\]", c))
    unchecked = 0
    for m in re.finditer(
            r"(\w+)\s*=\s*(?:\([^)]*\)\s*)?"
            r"(?:malloc|calloc|realloc|kmalloc|kzalloc)\s*\(", c):
        v, after = m.group(1), c[m.end():m.end() + 400]
        if not re.search(r"if\s*\(\s*!?\s*" + re.escape(v) + r"\b|"
                         + re.escape(v) + r"\s*(?:==|!=)\s*(?:NULL|nullptr)",
                         after):
            unchecked += 1
    feats = [sinks, safe, alloc, frees, guards, checks, guarded,
             len(sink_lines) - guarded, deref, arith, casts, returns,
             err_ret, goto, labels, loops, ptr, addr, idx, unchecked,
             sinks / (safe + 1), alloc / (frees + 1),
             guards / (sinks + 1), checks / nl, returns / nl,
             err_ret / (returns + 1), deref / nl, arith / nl,
             casts / nl, loops / nl, abs(alloc - frees),
             max(alloc - frees, 0), max(frees - alloc, 0)]
    feats += [1.0 if s in low else 0.0 for s in _SINKS + _SAFE]
    feats += [low.count(k) / nl for k in _DENSITY]
    return [float(x) for x in feats]


def _read_jsonl(path: Path):
    if not path.exists():
        raise FileNotFoundError(
            f"{path} missing -- download PrimeVul splits first "
            f"(see REAL_DATA_TRAINING.md); training itself is offline")
    return [json.loads(l) for l in path.read_text(errors="replace").splitlines()
            if l.strip()]


class StructModel:
    """Stdlib inference: structural channel + token blend + abstention."""

    def __init__(self, payload: dict):
        self.meta = {k: v for k, v in payload.items()
                     if k not in ("weights", "mu", "sd")}
        self.w = payload["weights"]
        self.mu = payload["mu"]
        self.sd = payload["sd"]
        self.bias = float(payload.get("bias", 0.0))
        self.ens = payload.get("ensemble", {})

    @classmethod
    def load(cls, path=None):
        p = Path(path) if path else ROOT / "models" / MODEL_FILE
        return cls(json.loads(p.read_text()))

    def logit(self, code: str) -> float:
        x = structural_features(code)
        return sum(wi * max(-5.0, min(5.0, (xi - mi) / (si or 1e-9)))
                   for wi, xi, mi, si in zip(self.w, x, self.mu, self.sd)
                   ) + self.bias

    def predict(self, code: str) -> dict:
        logit = self.logit(code)
        prob = 1.0 / (1.0 + math.exp(-max(min(logit, 30), -30)))
        return {"probability_vulnerable": round(prob, 4),
                "logit": round(logit, 4),
                "model": "patchguard-struct",
                "parameters": self.meta.get("parameters"),
                "note": "prioritisation signal only; rule engine decides"}

    def predict_ensemble(self, code: str) -> dict:
        """Token+structural blend, Platt-calibrated, with abstention."""
        from .tokenfeat import TokenModel
        e = self.ens
        tok = TokenModel.load().logit(code)
        struct = self.logit(code)
        z = (e["alpha_token"] * (tok - e["token_mean"]) / e["token_std"]
             + (1 - e["alpha_token"]) * (struct - e["struct_mean"])
             / e["struct_std"])
        cal = e["platt_a"] * z + e["platt_b"]
        prob = 1.0 / (1.0 + math.exp(-max(min(cal, 30), -30)))
        abstain = e["abstain_low"] < prob < e["abstain_high"]
        return {"probability_vulnerable": round(prob, 4),
                "ensemble_score": round(z, 4),
                "token_logit": round(tok, 4),
                "struct_logit": round(struct, 4),
                "abstain": abstain,
                "verdict": ("abstain -- rule engine/human decides"
                            if abstain else
                            "flag" if prob >= 0.5 else "clear"),
                "model": "patchguard-ensemble-step3",
                "note": "prioritisation signal only; rule engine decides"}


def predict_struct(code: str, path=None) -> dict:
    return StructModel.load(path).predict(code)


def predict_ensemble(code: str, path=None) -> dict:
    return StructModel.load(path).predict_ensemble(code)


def train_struct(epochs=60, lr=0.05, l2=1e-3, pair_w=1.0, seeds=5,
                 log=print) -> dict:
    """Train structural channel (numpy) + validation-selected ensemble."""
    import numpy as np
    from .tokenfeat import TokenModel, _metrics
    t0 = time.time()
    data = {}
    for s in ("train", "valid", "test"):
        rows = _read_jsonl(PAIRED_DIR / f"primevul_{s}_paired.jsonl")
        data[s] = {
            "rows": rows,
            "X": np.array([structural_features(r["func"]) for r in rows]),
            "y": np.array([r["target"] for r in rows]),
            "lens": np.array([len(r["func"].split()) for r in rows]),
        }
    mu = data["train"]["X"].mean(0)
    sd = data["train"]["X"].std(0) + 1e-9

    def Z(X):
        return np.clip((X - mu) / sd, -5, 5)

    def train_one(X, y, seed):
        rng = np.random.default_rng(seed)
        w = np.zeros(X.shape[1]); b = 0.0; pairs = len(y) // 2
        for ep in range(epochs):
            order = rng.permutation(pairs)
            step = lr / (1 + ep * 0.05)
            for s0 in range(0, pairs, 64):
                sel = order[s0:s0 + 64]
                rows = np.concatenate([sel * 2, sel * 2 + 1])
                xb, yb = X[rows], y[rows].astype(float)
                z = xb @ w + b
                p = 1 / (1 + np.exp(-z))
                g = (p - yb) / len(rows)
                gw = xb.T @ g + l2 * w
                gb = g.sum()
                d = z[:len(sel)] - z[len(sel):]
                coeff = -pair_w / (1 + np.exp(d)) / len(sel)
                gw += (xb[:len(sel)] - xb[len(sel):]).T @ coeff
                w -= step * gw; b -= step * gb
        return w, b

    ws, bs = [], []
    for seed in range(seeds):
        w, b = train_one(Z(data["train"]["X"]), data["train"]["y"], seed)
        ws.append(w); bs.append(b)
    w = np.mean(ws, axis=0); b = float(np.mean(bs))
    struct = {s: Z(data[s]["X"]) @ w + b for s in data}
    tm = TokenModel.load()
    tok = {s: np.array([tm.logit(r["func"]) for r in data[s]["rows"]])
           for s in data}
    vy, vl = data["valid"]["y"], data["valid"]["lens"]
    # Blend weight selected on validation only.
    best = None
    for alpha in np.linspace(0, 1, 21):
        s = (alpha * (tok["valid"] - tok["valid"].mean()) / tok["valid"].std()
             + (1 - alpha) * (struct["valid"] - struct["valid"].mean())
             / struct["valid"].std())
        m = _metrics(vy, s, lens=vl)
        score = m["auc"] + m.get("pair_accuracy", 0)
        if best is None or score > best[0]:
            best = (score, float(alpha), m)
    alpha = best[1]

    def ens_score(split):
        return (alpha * (tok[split] - tok["valid"].mean()) / tok["valid"].std()
                + (1 - alpha) * (struct[split] - struct["valid"].mean())
                / struct["valid"].std())

    # Platt calibration (a,b) on validation by simple Newton steps.
    zv, yv = ens_score("valid"), vy.astype(float)
    a, bb = 1.0, 0.0
    for _ in range(50):
        p = 1 / (1 + np.exp(-(a * zv + bb)))
        g = np.array([((p - yv) * zv).sum(), (p - yv).sum()])
        wgt = p * (1 - p) + 1e-9
        H = np.array([[(wgt * zv * zv).sum(), (wgt * zv).sum()],
                      [(wgt * zv).sum(), wgt.sum()]])
        step = np.linalg.solve(H, g)
        a -= step[0]; bb -= step[1]
    # Abstention band: middle 40% of validation calibrated probs.
    pv = 1 / (1 + np.exp(-(a * zv + bb)))
    lo, hi = float(np.quantile(pv, 0.30)), float(np.quantile(pv, 0.70))

    def selective(split):
        z = ens_score(split)
        p = 1 / (1 + np.exp(-(a * z + bb)))
        y = data[split]["y"]
        keep = (p <= lo) | (p >= hi)
        pred = (p >= 0.5).astype(int)
        return {
            "coverage": round(float(keep.mean()), 4),
            "accuracy_kept": round(float((pred[keep] == y[keep]).mean()), 4)
            if keep.sum() else None,
            "accuracy_all": round(float((pred == y).mean()), 4),
            "brier": round(float(np.mean((p - y) ** 2)), 4),
            "ece_10bin": round(float(sum(
                abs(p[(p >= i / 10) & (p < (i + 1) / 10)].mean()
                    - y[(p >= i / 10) & (p < (i + 1) / 10)].mean())
                * ((p >= i / 10) & (p < (i + 1) / 10)).mean()
                for i in range(10)
                if ((p >= i / 10) & (p < (i + 1) / 10)).sum())), 4),
        }

    metrics = {
        "struct_valid": _metrics(vy, struct["valid"], lens=vl),
        "struct_test": _metrics(data["test"]["y"], struct["test"],
                                lens=data["test"]["lens"]),
        "token_valid": _metrics(vy, tok["valid"], lens=vl),
        "token_test": _metrics(data["test"]["y"], tok["test"],
                               lens=data["test"]["lens"]),
        "ensemble_valid": best[2],
        "ensemble_test": _metrics(data["test"]["y"], ens_score("test"),
                                  lens=data["test"]["lens"]),
        "selective_valid": selective("valid"),
        "selective_test": selective("test"),
    }
    # Unpaired ranking check for ensemble (not used for selection).
    try:
        vrows = _read_jsonl(FULL_DIR / "primevul_valid.jsonl")
        vpos = [r for r in vrows if r["target"] == 1]
        vneg = [r for r in vrows if r["target"] == 0]
        rng = np.random.default_rng(7)
        sel = vpos + [vneg[i] for i in
                      rng.choice(len(vneg), 6000, replace=False)]
        xs = np.array([structural_features(r["func"]) for r in sel])
        ss = Z(xs) @ w + b
        tt = np.array([tm.logit(r["func"]) for r in sel])
        zz = (alpha * (tt - tok["valid"].mean()) / tok["valid"].std()
              + (1 - alpha) * (ss - struct["valid"].mean())
              / struct["valid"].std())
        uy = np.array([r["target"] for r in sel])
        metrics["ensemble_unpaired_valid_subsample"] = _metrics(uy, zz)
        metrics["ensemble_unpaired_valid_subsample"]["rows"] = int(len(sel))
    except Exception as exc:
        log(f"unpaired check skipped: {exc}")
    payload = {
        "model": "patchguard-struct", "version": 1,
        "parameters": int(len(w) + 1),
        "features": "91 structural/data-flow features (guard-before-sink, "
                    "unchecked alloc, alloc/free balance, sink/safe-API, "
                    "check/deref/arith densities); no length feature",
        "recipe": {"epochs": epochs, "lr": lr, "l2": l2,
                   "pair_weight": pair_w, "seeds_averaged": seeds,
                   "loss": "pairwise ranking + BCE, paired PrimeVul train",
                   "selection": "blend/calibration/abstention on paired "
                                "validation only",
                   "training": "numpy CPU; inference stdlib"},
        "datasets": {s: {"rows": int(len(data[s]["y"])),
                         "vulnerable": int(data[s]["y"].sum())}
                     for s in data},
        "bias": b,
        "weights": [round(float(x), 6) for x in w],
        "mu": [float(x) for x in mu],
        "sd": [float(x) for x in sd],
        "ensemble": {
            "alpha_token": alpha,
            "token_mean": float(tok["valid"].mean()),
            "token_std": float(tok["valid"].std()),
            "struct_mean": float(struct["valid"].mean()),
            "struct_std": float(struct["valid"].std()),
            "platt_a": float(a), "platt_b": float(bb),
            "abstain_low": lo, "abstain_high": hi,
        },
        "metrics": metrics,
        "train_seconds": round(time.time() - t0, 1),
    }
    out = ROOT / "models" / MODEL_FILE
    out.write_text(json.dumps(payload))
    log(f"saved {out} ({out.stat().st_size} bytes) metrics {metrics}")
    return {"status": "ok", "model_file": str(out),
            "parameters": int(len(w) + 1), "metrics": metrics,
            "ensemble": payload["ensemble"]}
