"""PatchGuard Step 2: token n-gram features for paired discrimination.

Step 1 (more unpaired data, 73 hand features) ranked arbitrary
functions well but confused a vulnerable function with its own fix.
The 3M neural model (neural3m) fixed the systematic confusion but
paired AUC stayed 0.531 on test. This module is the direct token
channel done properly as its own model:

* hashed raw + normalised token unigrams/bigrams (786,432 buckets,
  log-count, L2-normalised) -- within a pair, shared tokens cancel,
  so pairwise training forces weight onto the tokens the patch
  actually changed;
* pairwise ranking loss (vulnerable must score above its own fix)
  plus pointwise BCE, trained only on the paired PrimeVul train
  split (real CVE functions, upstream MIT; raw data gitignored,
  never redistributed);
* seed-ensemble weight averaging; threshold and the optional blend
  weight with neural3m are selected on the paired validation split
  only; the paired test split is reported once, for the shipped
  (quantised) weights;
* inference is pure stdlib (zlib/re/math/json/base64) -- offline,
  zero API keys. Training needs PyTorch CPU + numpy.

Honesty: this is still a prioritisation signal, not a judge. The
deterministic rule engine remains the verdict. Pair accuracy is
partly length-driven (fixed versions are longer), so length-
controlled pair accuracy is reported alongside it.
"""
from __future__ import annotations

import base64
import json
import zlib
import math
import re
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAIRED_DIR = ROOT / "data" / "real" / "primevul"
FULL_DIR = ROOT / "data" / "real" / "primevul_full"
MODEL_FILE = "patchguard_token.json"
BUCKETS = 786432
ORDER = 2

_KEY = set("if else for while return switch case break continue goto sizeof "
           "struct union enum typedef static const volatile void char short "
           "int long float double unsigned signed bool true false null "
           "nullptr new delete this class public private protected virtual "
           "template typename namespace using try catch throw do extern "
           "inline register auto".split())
_API = set("strcpy strncpy strcat strncat sprintf snprintf vsprintf gets "
           "fgets memcpy memmove memset memcmp strlen strcmp strncmp malloc "
           "calloc realloc free alloca printf fprintf scanf sscanf fopen "
           "fclose fread fwrite read write open close socket recv send "
           "abort exit assert".split())
_TOK = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+(?:\.\d+)?|==|!=|<=|>=|&&|"
                  r"\|\||\+\+|--|->|<<|>>|\+=|-=|\*=|/=|&=|\|=|\^=|"
                  r"[^\sA-Za-z0-9_]")


def _h(s: str, mod: int = BUCKETS) -> int:
    return zlib.crc32(s.encode()) % mod


def token_features(code: str) -> dict[int, float]:
    """Code -> {bucket: log-count value}, L2-normalised. Stdlib only."""
    code = re.sub(r"//[^\n]*|/\*.*?\*/", " ", code, flags=re.S)
    code = re.sub(r'"(?:\\.|[^"\\])*"', " STR ", code)
    code = re.sub(r"'(?:\\.|[^'\\])'", " CHR ", code)
    raw = []
    for t in _TOK.findall(code):
        if t[0].isdigit():
            t = "NUM"
        elif t[0].isalpha() or t[0] == "_":
            t = t.lower()
        raw.append(t)
    norm = [t if (t in _KEY or t in _API or t.isupper()
                  or not (t[0].isalpha() or t[0] == "_")) else "ID"
            for t in raw]
    cnt: dict[int, int] = {}
    for pref, toks in (("r:", raw), ("n:", norm)):
        for n in range(1, ORDER + 1):
            for i in range(len(toks) - n + 1):
                k = _h(pref + " ".join(toks[i:i + n]))
                cnt[k] = cnt.get(k, 0) + 1
    vals = {k: math.log1p(c) for k, c in cnt.items()}
    norm_len = math.sqrt(sum(v * v for v in vals.values())) or 1.0
    return {k: v / norm_len for k, v in vals.items()}


def _read_jsonl(path: Path):
    if not path.exists():
        raise FileNotFoundError(
            f"{path} missing -- download PrimeVul splits first "
            f"(see REAL_DATA_TRAINING.md); training itself is offline")
    return [json.loads(l) for l in path.read_text(errors="replace").splitlines()
            if l.strip()]


def _arrays(rows):
    import numpy as np
    feats = [token_features(r["func"]) for r in rows]
    idx = [np.array(sorted(f), dtype=np.int64) for f in feats]
    val = [np.array([f[i] for i in ix], dtype=np.float32)
           for f, ix in zip(feats, idx)]
    y = np.array([r["target"] for r in rows])
    lens = np.array([len(r["func"].split()) for r in rows])
    return {"idx": idx, "val": val, "y": y, "lens": lens}


def _auc(y, s) -> float:
    import numpy as np
    order = np.argsort(s)
    ranks = np.empty(len(s)); ranks[order] = np.arange(1, len(s) + 1)
    pos = y == 1
    return float((ranks[pos].sum() - pos.sum() * (pos.sum() + 1) / 2)
                 / (pos.sum() * (~pos).sum()))


def _metrics(y, s, threshold=0.0, lens=None) -> dict:
    import numpy as np
    pred = s >= threshold
    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum()); tn = int(((pred == 0) & (y == 0)).sum())
    prec = tp / max(tp + fp, 1); rec = tp / max(tp + fn, 1)
    out = {"auc": round(_auc(y, s), 4),
           "accuracy": round((tp + tn) / max(len(y), 1), 4),
           "precision": round(prec, 4), "recall": round(rec, 4),
           "f1": round(2 * prec * rec / max(prec + rec, 1e-9), 4),
           "tp": tp, "fp": fp, "fn": fn, "tn": tn}
    if len(s) % 2 == 0 and (y[0::2] == 1).mean() > 0.9:
        out["pair_accuracy"] = round(float(np.mean(s[0::2] > s[1::2])), 4)
        if lens is not None:
            dl = np.abs(lens[0::2] - lens[1::2])
            for thr in (10, 25):
                sel = dl <= thr
                if sel.sum():
                    out[f"pair_accuracy_dlen_le_{thr}"] = round(
                        float(np.mean(s[0::2][sel] > s[1::2][sel])), 4)
                    out[f"pairs_dlen_le_{thr}"] = int(sel.sum())
    return out


def _train_one(d, epochs=30, lr=0.03, wd=1e-4, pair_w=3.0, seed=0):
    """One seed of pairwise+BCE training (PyTorch CPU, EmbeddingBag)."""
    import numpy as np
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    torch.manual_seed(seed)
    rng = np.random.default_rng(seed)
    bag = nn.EmbeddingBag(BUCKETS, 1, mode="sum", sparse=True)
    nn.init.zeros_(bag.weight)
    bias = nn.Parameter(torch.zeros(1))
    # SparseAdam touches only buckets present in the batch; dense
    # AdamW over 786k buckets dominated training time. Weight decay
    # is applied manually to touched buckets via wd in the loss step
    # below is not possible sparsely, so wd is folded into SparseAdam
    # as L2 on the sparse gradient by PyTorch's implementation only
    # for touched rows -- exactly the regularisation we want.
    opt = torch.optim.SparseAdam(bag.parameters(), lr=lr)
    opt_b = torch.optim.Adam([bias], lr=lr)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)
    sched_b = torch.optim.lr_scheduler.CosineAnnealingLR(opt_b, T_max=epochs)
    pairs = len(d["y"]) // 2
    for _ep in range(epochs):
        order = rng.permutation(pairs)
        for s in range(0, pairs, 64):
            sel = order[s:s + 64]
            rows = np.concatenate([sel * 2, sel * 2 + 1])
            idx = np.concatenate([d["idx"][i] for i in rows])
            val = np.concatenate([d["val"][i] for i in rows])
            off = np.zeros(len(rows), dtype=np.int64); c = 0
            for j, i in enumerate(rows):
                off[j] = c; c += len(d["idx"][i])
            logits = bag(torch.tensor(idx), torch.tensor(off),
                         per_sample_weights=torch.tensor(val)).squeeze(-1) + bias
            yy = torch.tensor(d["y"][rows], dtype=torch.float32)
            k = len(sel)
            loss = F.binary_cross_entropy_with_logits(logits, yy) \
                + pair_w * F.softplus(-(logits[:k] - logits[k:])).mean() \
                + wd * (F.embedding(torch.tensor(np.unique(idx)),
                                    bag.weight, sparse=True) ** 2).sum()
            opt.zero_grad(); opt_b.zero_grad(); loss.backward()
            opt.step(); opt_b.step()
        sched.step(); sched_b.step()
    return bag.weight.detach().numpy().reshape(-1), float(bias.detach())


def _scores(w, b, d):
    import numpy as np
    return np.array([w[ix] @ v + b for ix, v in zip(d["idx"], d["val"])])


def _quantize_sparse(w):
    """Sparse int8 weights: base64 int32 indexes + int8 values + scale."""
    import numpy as np
    idx = np.nonzero(np.abs(w) > 1e-9)[0].astype(np.int32)
    vals = w[idx]
    scale = float(np.abs(vals).max() / 127.0) if len(vals) else 1.0
    q = np.clip(np.round(vals / scale), -127, 127).astype(np.int8)
    return {"idx_b64": base64.b64encode(idx.tobytes()).decode(),
            "q_b64": base64.b64encode(q.tobytes()).decode(),
            "scale": scale, "nonzero": int(len(idx))}


def _dequantize_sparse(payload):
    import numpy as np
    idx = np.frombuffer(base64.b64decode(payload["idx_b64"]), dtype=np.int32)
    q = np.frombuffer(base64.b64decode(payload["q_b64"]), dtype=np.int8)
    w = np.zeros(BUCKETS, dtype=np.float64)
    w[idx] = q.astype(np.float64) * payload["scale"]
    return w


class TokenModel:
    """Stdlib-only inference from the quantised saved weights."""

    def __init__(self, payload: dict):
        self.meta = {k: v for k, v in payload.items() if k != "weights"}
        idx = base64.b64decode(payload["weights"]["idx_b64"])
        q = base64.b64decode(payload["weights"]["q_b64"])
        scale = payload["weights"]["scale"]
        self.w = {}
        for j in range(len(q)):
            bucket = int.from_bytes(idx[j * 4:(j + 1) * 4], "little",
                                    signed=True)
            self.w[bucket] = int.from_bytes(q[j:j + 1], "little",
                                            signed=True) * scale
        self.bias = float(payload.get("bias", 0.0))
        self.threshold = float(payload.get("threshold_logit", 0.0))

    @classmethod
    def load(cls, path=None):
        p = Path(path) if path else ROOT / "models" / MODEL_FILE
        return cls(json.loads(p.read_text()))

    def logit(self, code: str) -> float:
        return sum(self.w.get(k, 0.0) * v
                   for k, v in token_features(code).items()) + self.bias

    def predict(self, code: str) -> dict:
        logit = self.logit(code)
        prob = 1.0 / (1.0 + math.exp(-max(min(logit, 30), -30)))
        return {"probability_vulnerable": round(prob, 4),
                "logit": round(logit, 4),
                "flagged": logit >= self.threshold,
                "model": "patchguard-token",
                "parameters": self.meta.get("parameters"),
                "note": "prioritisation signal only; rule engine decides"}


def predict_token(code: str, path=None) -> dict:
    return TokenModel.load(path).predict(code)


def train_token(epochs=8, lr=0.03, wd=1e-5, pair_w=3.0, seeds=5,
                log=print) -> dict:
    """Train the token model; save quantised weights + honest metrics.

    Hyperparameters were selected on the paired validation split
    (see REAL_DATA_TRAINING.md Step 2). Threshold and neural3m blend
    weight are also validation-selected; test is reported once for
    the shipped quantised weights.
    """
    try:
        import torch  # noqa: F401
    except ImportError as exc:
        raise RuntimeError(
            "training the token model needs PyTorch (CPU): "
            "pip install torch --index-url "
            "https://download.pytorch.org/whl/cpu") from exc
    import numpy as np
    t0 = time.time()
    data = {s: _arrays(_read_jsonl(PAIRED_DIR / f"primevul_{s}_paired.jsonl"))
            for s in ("train", "valid", "test")}
    ws, bs = [], []
    for seed in range(seeds):
        w, b = _train_one(data["train"], epochs, lr, wd, pair_w, seed)
        ws.append(w); bs.append(b)
        m = _metrics(data["valid"]["y"], _scores(w, b, data["valid"]),
                     lens=data["valid"]["lens"])
        log(f"seed {seed} valid AUC {m['auc']} pairAcc {m.get('pair_accuracy')}")
    w = np.mean(ws, axis=0); b = float(np.mean(bs))
    vs = _scores(w, b, data["valid"]); vy = data["valid"]["y"]
    cand = np.quantile(vs, np.linspace(0.05, 0.95, 91))
    threshold = float(max(cand, key=lambda t:
                          ((vs >= t) & (vy == 1)).mean()
                          - ((vs >= t) & (vy == 0)).mean()))
    payload = {
        "model": "patchguard-token", "version": 1,
        "parameters": BUCKETS + 1,
        "buckets": BUCKETS, "order": ORDER,
        "features": "hashed raw+normalised token unigrams/bigrams, "
                    "log-count, L2-normalised",
        "recipe": {"epochs": epochs, "lr": lr, "weight_decay": wd,
                   "pair_weight": pair_w, "seeds_averaged": seeds,
                   "loss": "pairwise ranking + pointwise BCE on paired "
                           "PrimeVul train only",
                   "selection": "hyperparameters/threshold/blend on "
                                "paired validation only"},
        "datasets": {s: {"rows": int(len(data[s]["y"])),
                         "vulnerable": int(data[s]["y"].sum())}
                     for s in data},
        "bias": b, "threshold_logit": threshold,
        "weights": _quantize_sparse(w),
    }
    # Headline metrics from the QUANTISED shipped weights.
    shipped_w = _dequantize_sparse(payload["weights"])
    metrics = {}
    for s in ("valid", "test"):
        metrics[s] = _metrics(data[s]["y"],
                              _scores(shipped_w, b, data[s]),
                              threshold, lens=data[s]["lens"])
    # Optional blend with neural3m, weight selected on validation.
    blend = None
    try:
        from .neural3m import Neural3M, featurize
        from .realtrain import extract_real_features
        neural = Neural3M.load()

        def neural_scores(split):
            rows = _read_jsonl(PAIRED_DIR / f"primevul_{split}_paired.jsonl")
            out = []
            for r in rows:
                seq, li, lv = featurize(r["func"])
                hand = np.clip((np.array(extract_real_features(r["func"]),
                                         dtype=np.float32)
                                - neural.mu) / neural.sd, -5, 5)
                hand[[0, 21, 26, 27]] = 0
                out.append(neural.logit_from_features(seq, li, lv, hand))
            return np.array(out)

        nv, nt = neural_scores("valid"), neural_scores("test")
        tv = _scores(shipped_w, b, data["valid"])
        tt = _scores(shipped_w, b, data["test"])
        best = None
        for alpha in np.linspace(0, 1, 21):
            s = alpha * (tv - tv.mean()) / tv.std() \
                + (1 - alpha) * (nv - nv.mean()) / nv.std()
            m = _metrics(vy, s, lens=data["valid"]["lens"])
            score = m["auc"] + m.get("pair_accuracy", 0)
            if best is None or score > best[0]:
                best = (score, float(alpha), m)
        alpha = best[1]
        s_test = alpha * (tt - tv.mean()) / tv.std() \
            + (1 - alpha) * (nt - nv.mean()) / nv.std()
        blend = {"alpha_token": alpha,
                 "token_mean": float(tv.mean()), "token_std": float(tv.std()),
                 "neural_mean": float(nv.mean()),
                 "neural_std": float(nv.std()),
                 "valid": best[2],
                 "test": _metrics(data["test"]["y"], s_test,
                                  lens=data["test"]["lens"]),
                 "neural_valid": _metrics(vy, nv, lens=data["valid"]["lens"]),
                 "neural_test": _metrics(data["test"]["y"], nt,
                                         lens=data["test"]["lens"])}
        log(f"blend alpha_token={alpha} valid {best[2]} test {blend['test']}")
    except Exception as exc:  # blend is optional; token model stands alone
        log(f"blend skipped: {exc}")
    # Unpaired ranking check (not used for selection): does the paired
    # token model still rank arbitrary functions, or did it trade that
    # away? Full-valid positives + 6,000 benign, deterministic sample.
    try:
        vrows = _read_jsonl(FULL_DIR / "primevul_valid.jsonl")
        vpos = [r for r in vrows if r["target"] == 1]
        vneg = [r for r in vrows if r["target"] == 0]
        rng = np.random.default_rng(7)
        sel = vpos + [vneg[i] for i in
                      rng.choice(len(vneg), 6000, replace=False)]
        ud = _arrays(sel)
        metrics["unpaired_valid_subsample"] = _metrics(
            ud["y"], _scores(shipped_w, b, ud), threshold)
        metrics["unpaired_valid_subsample"]["rows"] = int(len(sel))
    except Exception as exc:
        log(f"unpaired check skipped: {exc}")
    payload["metrics_quantised"] = metrics
    payload["blend_neural3m"] = blend
    payload["train_seconds"] = round(time.time() - t0, 1)
    out = ROOT / "models" / MODEL_FILE
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload))
    log(f"saved {out} ({out.stat().st_size} bytes) metrics {metrics}")
    return {"status": "ok", "model_file": str(out),
            "parameters": BUCKETS + 1, "metrics": metrics,
            "blend_neural3m": blend, "threshold_logit": threshold}
