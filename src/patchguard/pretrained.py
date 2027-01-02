"""PatchGuard Step 6: frozen pretrained code-model channel.

Steps 2-5 are hand-built channels (tokens, structure, taint,
inter-procedural). Step 6 adds the channel they cannot imitate: a
real pretrained code transformer -- microsoft/codebert-base
(125M parameters, MIT, pretrained on CodeSearchNet) in its INT8
ONNX form (126 MB, ``sekarkrishna/codebert-int8``, MIT derivative) --
used *frozen*: no fine-tuning is claimed or done. A small linear
probe (pairwise ranking + BCE, like Steps 3-5) is trained on
CodeBERT embeddings of paired PrimeVul functions, then blended with
the Step 5 channels; blend, calibration and abstention are selected
on paired validation only.

Honest scope, stated up front:

* The 126 MB weights are NOT in this repo. They are fetched only by
  the explicit ``patchguard --download-codebert`` command (SHA-256
  pinned below), after which inference is fully offline. Core
  review never touches the network or this model.
* Inference needs the optional ``patchguard[pretrained]`` extra
  (onnxruntime + tokenizers + numpy). Without it, or without the
  downloaded weights, this channel errors with instructions instead
  of guessing.
* CPU budget forces a two-stage reduction: deterministic
  sink/guard-relevant line selection (top 20 lines by keyword
  score, order preserved, signature kept), then head+tail
  truncation to 192 BPE tokens. PrimeVul functions are long
  (median ~1,000 CodeBERT tokens), so most of a typical function
  is *not seen* by this channel. A first experiment with plain
  head+tail 128 tokens was noise (66% of pairs had identical
  embeddings because the fix sat in the unseen middle; validation
  blend weight 0.0) -- recorded in REAL_DATA_TRAINING.md.
* Frozen embeddings + linear probe is weaker than fine-tuning
  CodeBERT end to end (needs PyTorch/GPU-scale compute this
  environment does not have). It is a prioritisation signal like
  every other channel; the deterministic rule engine decides.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAIRED_DIR = ROOT / "data" / "real" / "primevul"
FULL_DIR = ROOT / "data" / "real" / "primevul_full"
MODEL_FILE = "patchguard_pretrained.json"

MAX_LEN = 192            # head 96 + tail 96 BPE tokens (CPU budget)
SELECT_LINES = 20        # sink/guard-relevant lines kept before that
EMB_DIM = 768
CODEBERT_REPO = "sekarkrishna/codebert-int8"
CODEBERT_BASE = ("https://huggingface.co/" + CODEBERT_REPO
                 + "/resolve/main/")
# Pinned at download time (2027-01-02); a mismatch aborts the fetch.
CODEBERT_FILES = {
    "model_quantized.onnx":
        "149eb7ed0e3b5b1cf6a7e0194c56a1b83ba104baecb746b40a6b6c0c4ba1b061",
    "tokenizer.json":
        "799b85af29238d0eafab6aedf043a70696b83348bd6a86bf0ab6fd09cff9447f",
    "config.json":
        "742474d6148a061fa975dadc09ce93725fa9673c55421ed316ef75532cc6b7aa",
    "LICENSE":
        "7df20dcdf9197e9945c14858d41c60f11b52b93e5b69e2b63416b874d598d322",
}


def head_tail(ids, max_len=MAX_LEN):
    """First half + last half of a token-id list (pure, testable)."""
    ids = list(ids)
    if len(ids) <= max_len:
        return ids
    head = max_len // 2
    return ids[:head] + ids[-(max_len - head):]


_RELEVANT = re.compile(
    r"strcpy|strcat|memcpy|memmove|memset|sprintf|vsprintf|gets|"
    r"scanf|malloc|calloc|realloc|free|alloca|strlen|sizeof|memcmp|"
    r"strcmp|strncpy|snprintf|system|popen|exec|open|read|recv|"
    r"copy_from_user|check|valid|bound|len|size|if\s*\(|return|"
    r"assert|BUG|WARN|goto|error|fail|null|NULL")
_OPERATOR = re.compile(r"\[.*\]|->|\*|\+\+|--|<<|>>|&|\|")


def select_relevant_lines(code: str, max_lines=SELECT_LINES) -> str:
    """Keep the sink/guard-relevant lines of a long function.

    Deterministic keyword scoring, original order preserved,
    signature and closing lines always kept. This is what lets a
    192-token CPU budget see the part of a ~1,000-token function
    where a fix usually lands, instead of only its head and tail.
    """
    lines = code.splitlines()
    if len(lines) <= max_lines:
        return code
    scored = [(2 * len(_RELEVANT.findall(line))
               + (1 if _OPERATOR.search(line) else 0), i)
              for i, line in enumerate(lines)]
    keep = set(range(min(2, len(lines))))
    keep |= set(range(max(0, len(lines) - 1), len(lines)))
    for score, i in sorted(scored, reverse=True):
        if len(keep) >= max_lines:
            break
        if score > 0:
            keep.add(i)
    return "\n".join(lines[i] for i in sorted(keep))


def codebert_dir():
    """Locate downloaded CodeBERT weights, or None."""
    cands = []
    env = os.environ.get("PATCHGUARD_CODEBERT_DIR")
    if env:
        cands.append(Path(env))
    cands.append(ROOT / "data" / "pretrained" / "codebert-int8")
    cands.append(Path.home() / ".cache" / "patchguard" / "codebert-int8")
    for c in cands:
        if (c / "model_quantized.onnx").exists() and \
                (c / "tokenizer.json").exists():
            return c
    return None


def download_codebert(dest=None, log=print) -> dict:
    """Explicit ONLINE fetch of the INT8 CodeBERT weights (126 MB).

    SHA-256 of every file is pinned in CODEBERT_FILES; a mismatch
    deletes the file and aborts. Nothing downloaded is executed --
    the ONNX graph is only ever run through onnxruntime inference.
    """
    import urllib.request
    dest = Path(dest) if dest else \
        ROOT / "data" / "pretrained" / "codebert-int8"
    dest.mkdir(parents=True, exist_ok=True)
    got = {}
    for name, want in CODEBERT_FILES.items():
        path = dest / name
        if path.exists() and \
                hashlib.sha256(path.read_bytes()).hexdigest() == want:
            got[name] = "already present, sha256 ok"
            continue
        tmp = dest / (name + ".part")
        log(f"downloading {name} from {CODEBERT_REPO} ...")
        urllib.request.urlretrieve(CODEBERT_BASE + name, tmp)
        digest = hashlib.sha256(tmp.read_bytes()).hexdigest()
        if digest != want:
            tmp.unlink(missing_ok=True)
            raise RuntimeError(
                f"sha256 mismatch for {name}: got {digest}, "
                f"pinned {want}; aborted, nothing kept")
        tmp.replace(path)
        got[name] = f"{path.stat().st_size} bytes, sha256 ok"
    return {"status": "ok", "dir": str(dest), "files": got,
            "license": "MIT (microsoft/codebert-base derivative)",
            "note": "inference is offline from here on"}


class _Embedder:
    """Frozen CodeBERT INT8 ONNX: [pooler_tanh | mean_pool] 1536-d."""

    def __init__(self, model_dir=None):
        d = Path(model_dir) if model_dir else codebert_dir()
        if d is None:
            raise FileNotFoundError(
                "CodeBERT weights not found -- run the explicit "
                "`patchguard --download-codebert` once (126 MB, MIT), "
                "or set PATCHGUARD_CODEBERT_DIR; core review does "
                "not need them")
        import onnxruntime as ort
        from tokenizers import Tokenizer
        self.dir = d
        self.tok = Tokenizer.from_file(str(d / "tokenizer.json"))
        self.tok.no_padding()
        self.tok.no_truncation()
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = os.cpu_count() or 4
        self.sess = ort.InferenceSession(
            str(d / "model_quantized.onnx"), sess_options=opts,
            providers=["CPUExecutionProvider"])

    def embed(self, texts, batch=32):
        """Embed texts; return (emb [n,1536], orig_counts, sel_counts).

        Relevant-line selection runs first, then head+tail
        truncation; batches are length-sorted to cut padding.
        """
        import numpy as np
        orig_counts, sel_counts, encs = [], [], []
        for t in texts:
            orig_counts.append(len(self.tok.encode(t).ids))
            ids = self.tok.encode(select_relevant_lines(t)).ids
            sel_counts.append(len(ids))
            encs.append(head_tail(ids))
        out = np.zeros((len(texts), 2 * EMB_DIM), dtype=np.float32)
        order = sorted(range(len(texts)), key=lambda i: len(encs[i]))
        for s in range(0, len(order), batch):
            idx = order[s:s + batch]
            chunk = [encs[i] for i in idx]
            width = max(len(e) for e in chunk)
            ids = np.ones((len(chunk), width), dtype=np.int64)
            mask = np.zeros_like(ids)
            for j, e in enumerate(chunk):
                ids[j, :len(e)] = e
                mask[j, :len(e)] = 1
            hidden, pooled = self.sess.run(
                None, {"input_ids": ids, "attention_mask": mask})
            m = mask.astype(np.float32)[..., None]
            mean = (hidden * m).sum(1) / np.maximum(m.sum(1), 1)
            for j, i in enumerate(idx):
                out[i, :EMB_DIM] = pooled[j]
                out[i, EMB_DIM:] = mean[j]
        return out, orig_counts, sel_counts


def _read_jsonl(path: Path):
    if not path.exists():
        raise FileNotFoundError(
            f"{path} missing -- download PrimeVul splits first "
            f"(see REAL_DATA_TRAINING.md); training itself is offline")
    return [json.loads(l) for l in
            path.read_text(errors="replace").splitlines() if l.strip()]


def _embed_split(embedder, rows, cache_name, log=print):
    """Embed rows with a resumable on-disk cache (data/, gitignored).

    Cache is keyed by the rows' func_hash list; a mismatch recomputes.
    Partial progress is saved every 512 rows so an interrupted
    ~30-minute CPU run resumes instead of restarting.
    """
    import numpy as np
    cache_dir = ROOT / "data" / "pretrained"
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache = cache_dir / f"codebert192sel_{cache_name}.npz"
    hashes = np.array([r.get("func_hash", "") for r in rows])
    if cache.exists():
        z = np.load(cache, allow_pickle=True)  # own cache
        if list(z["hashes"]) == list(hashes) and \
                int(z["done"]) == len(rows):
            log(f"{cache_name}: embeddings from cache ({len(rows)})")
            return z["emb"].astype(np.float32), z["counts"]
        emb = np.zeros((len(rows), 2 * EMB_DIM), dtype=np.float16)
        counts = np.zeros(len(rows), dtype=np.int32)
        done = 0
        if list(z["hashes"]) == list(hashes):
            done = int(z["done"])
            emb[:done] = z["emb"][:done]
            counts[:done] = z["counts"][:done]
            log(f"{cache_name}: resuming embeddings at {done}/"
                f"{len(rows)}")
    else:
        emb = np.zeros((len(rows), 2 * EMB_DIM), dtype=np.float16)
        counts = np.zeros(len(rows), dtype=np.int32)
        done = 0
    t0 = time.time()
    while done < len(rows):
        chunk = rows[done:done + 512]
        e, c, _sel = embedder.embed([r["func"] for r in chunk])
        emb[done:done + len(chunk)] = e.astype(np.float16)
        counts[done:done + len(chunk)] = c
        done += len(chunk)
        np.savez_compressed(cache, emb=emb, counts=counts,
                            hashes=hashes, done=done)
        rate = done / max(time.time() - t0, 1e-9)
        log(f"{cache_name}: embedded {done}/{len(rows)} "
            f"({time.time() - t0:.0f}s this run)")
    return emb.astype(np.float32), counts


def _channel_logits(rows, cache_name, log=print):
    """Step 2-5 channel logits for rows, cached like embeddings."""
    import numpy as np
    cache = ROOT / "data" / "pretrained" / f"channels_{cache_name}.npz"
    hashes = np.array([r.get("func_hash", "") for r in rows])
    if cache.exists():
        z = np.load(cache, allow_pickle=True)  # own cache
        if list(z["hashes"]) == list(hashes):
            return {k: z[k] for k in
                    ("token", "struct", "taint", "inter")}
    from .interproc import InterModel
    from .structfeat import StructModel
    from .taintfeat import TaintModel
    from .tokenfeat import TokenModel
    models = {"token": TokenModel.load(), "struct": StructModel.load(),
              "taint": TaintModel.load(), "inter": InterModel.load()}
    out = {}
    for k, m in models.items():
        t0 = time.time()
        out[k] = np.array([m.logit(r["func"]) for r in rows])
        log(f"{cache_name}: {k} logits {len(rows)} "
            f"({time.time() - t0:.0f}s)")
    np.savez_compressed(cache, hashes=hashes, **out)
    return out


class PretrainedModel:
    """Linear probe on frozen CodeBERT embeddings + Step 6 ensemble."""

    def __init__(self, payload: dict):
        self.meta = {k: v for k, v in payload.items()
                     if k not in ("weights", "mu", "sd")}
        self.w, self.mu, self.sd = (payload["weights"], payload["mu"],
                                    payload["sd"])
        self.bias = float(payload.get("bias", 0.0))
        self.variant = payload.get("variant", "concat")
        self.ens = payload.get("ensemble", {})
        self._embedder = None

    @classmethod
    def load(cls, path=None):
        p = Path(path) if path else ROOT / "models" / MODEL_FILE
        return cls(json.loads(p.read_text()))

    def _slice(self, emb):
        if self.variant == "cls":
            return emb[:EMB_DIM]
        if self.variant == "mean":
            return emb[EMB_DIM:]
        return emb

    def logit_from_embedding(self, emb) -> float:
        x = self._slice(list(emb))
        return float(sum(
            wi * max(-5.0, min(5.0, (float(xi) - mi) / (si or 1e-9)))
            for wi, xi, mi, si in zip(self.w, x, self.mu,
                                      self.sd)) + self.bias)

    def logit(self, code: str) -> float:
        if self._embedder is None:
            self._embedder = _Embedder()
        emb, _orig, _sel = self._embedder.embed([code])
        return self.logit_from_embedding(emb[0])

    def predict_ensemble(self, code: str) -> dict:
        from .interproc import InterModel, inter_analysis
        from .structfeat import StructModel
        from .taintfeat import TaintModel
        from .tokenfeat import TokenModel
        if self._embedder is None:
            self._embedder = _Embedder()
        emb, counts, sel_counts = self._embedder.embed([code])
        e = self.ens
        parts = {"token": TokenModel.load().logit(code),
                 "struct": StructModel.load().logit(code),
                 "taint": TaintModel.load().logit(code),
                 "inter": InterModel.load().logit(code),
                 "pretrained": self.logit_from_embedding(emb[0])}
        z = sum(e[f"w_{k}"] * (v - e[f"{k}_mean"]) / e[f"{k}_std"]
                for k, v in parts.items())
        cal = e["platt_a"] * z + e["platt_b"]
        prob = 1.0 / (1.0 + math.exp(-max(min(cal, 30), -30)))
        abstain = e["abstain_low"] < prob < e["abstain_high"]
        ia = inter_analysis(code)
        return {"probability_vulnerable": round(prob, 4),
                "ensemble_score": round(z, 4),
                **{f"{k}_logit": round(v, 4) for k, v in parts.items()},
                "abstain": abstain,
                "verdict": ("abstain -- rule engine/human decides"
                            if abstain else
                            "flag" if prob >= 0.5 else "clear"),
                "model": "patchguard-ensemble-step6",
                "pretrained_backbone":
                    "microsoft/codebert-base INT8 ONNX, frozen",
                "codebert_tokens_seen": int(min(sel_counts[0],
                                                MAX_LEN)),
                "codebert_tokens_selected": int(sel_counts[0]),
                "codebert_tokens_total": int(counts[0]),
                "truncated": bool(sel_counts[0] > MAX_LEN),
                "interprocedural_flows": ia["flows"],
                "unsanitised_flows": sum(1 for f in ia["flows"]
                                         if not f["sanitised"]),
                "note": "prioritisation signal only; rule engine "
                        "decides"}


def predict_pretrained(code: str, path=None) -> dict:
    return PretrainedModel.load(path).predict_ensemble(code)


def train_pretrained(epochs=40, lr=0.01, pair_w=1.0, seeds=3,
                     log=print) -> dict:
    """Train the linear probe + validation-selected 5-way blend.

    Embeddings are computed once and cached under data/pretrained/
    (gitignored); on this 4-CPU environment the first run takes
    roughly half an hour, reruns are seconds.
    """
    import numpy as np
    from .interproc import InterModel
    from .tokenfeat import _metrics
    t0 = time.time()
    embedder = _Embedder()
    data = {}
    for s in ("train", "valid", "test"):
        rows = _read_jsonl(PAIRED_DIR / f"primevul_{s}_paired.jsonl")
        emb, counts = _embed_split(embedder, rows, s, log=log)
        data[s] = {"rows": rows, "emb": emb, "counts": counts,
                   "y": np.array([r["target"] for r in rows]),
                   "lens": np.array([len(r["func"].split())
                                     for r in rows]),
                   "chan": _channel_logits(rows, s, log=log)}
    variants = {"cls": slice(0, EMB_DIM),
                "mean": slice(EMB_DIM, 2 * EMB_DIM),
                "concat": slice(0, 2 * EMB_DIM)}

    def train_probe(X, y, l2):
        """Adam minibatch pairwise+BCE, seed-averaged (like Steps 3-5).

        Full-batch gradient descent on 768-1536 correlated embedding
        dims oscillates; minibatch Adam is the stable recipe here.
        """
        mu, sd = X.mean(0), X.std(0) + 1e-9
        Z = np.clip((X - mu) / sd, -5, 5)
        pairs = len(y) // 2
        ws, bs = [], []
        for seed in range(seeds):
            rng = np.random.default_rng(seed)
            w = np.zeros(Z.shape[1]); b = 0.0
            mw = np.zeros_like(w); vw = np.zeros_like(w)
            mb = vb = 0.0; t = 0
            for _ep in range(epochs):
                order = rng.permutation(pairs)
                for s0 in range(0, pairs, 64):
                    sel = order[s0:s0 + 64]
                    rows = np.concatenate([sel * 2, sel * 2 + 1])
                    xb = Z[rows].astype(np.float64)
                    yb = y[rows].astype(float)
                    z = xb @ w + b
                    prob = 1 / (1 + np.exp(-z))
                    g = (prob - yb) / len(rows)
                    gw = xb.T @ g + l2 * w
                    gb = g.sum()
                    d = z[:len(sel)] - z[len(sel):]  # vuln - fixed
                    coeff = -pair_w / (1 + np.exp(d)) / len(sel)
                    gw += (xb[:len(sel)] - xb[len(sel):]).T @ coeff
                    t += 1
                    mw = 0.9 * mw + 0.1 * gw
                    vw = 0.999 * vw + 0.001 * gw * gw
                    mb = 0.9 * mb + 0.1 * gb
                    vb = 0.999 * vb + 0.001 * gb * gb
                    w -= lr * (mw / (1 - 0.9 ** t)) / (
                        np.sqrt(vw / (1 - 0.999 ** t)) + 1e-8)
                    b -= lr * (mb / (1 - 0.9 ** t)) / (
                        np.sqrt(vb / (1 - 0.999 ** t)) + 1e-8)
            ws.append(w); bs.append(b)
        return np.mean(ws, axis=0), float(np.mean(bs)), mu, sd

    def pair_stats(logits):
        """Tie-aware pair accuracy: identical embeddings tie at 0.5
        instead of counting as a miss (the head+tail-128 lesson)."""
        v, f = logits[0::2], logits[1::2]
        return {"pair_tie_fraction": round(float(np.mean(v == f)), 4),
                "pair_accuracy_tie_aware": round(
                    float(np.mean(v > f) + 0.5 * np.mean(v == f)), 4)}

    def probe_logits(split, variant, w, b, mu, sd):
        X = data[split]["emb"][:, variants[variant]]
        Z = np.clip((X - mu) / sd, -5, 5)
        return Z @ w + b

    # Variant + L2 selected on paired validation only.
    vy, vl = data["valid"]["y"], data["valid"]["lens"]
    trials = {}
    best = None
    for variant in variants:
        for l2 in (0.0003, 0.001, 0.003, 0.01, 0.03):
            w, b, mu, sd = train_probe(
                data["train"]["emb"][:, variants[variant]],
                data["train"]["y"], l2)
            vlogits = probe_logits("valid", variant, w, b, mu, sd)
            m = _metrics(vy, vlogits, lens=vl)
            m.update(pair_stats(vlogits))
            trials[f"{variant}/l2={l2}"] = {
                "valid_auc": m["auc"],
                "valid_pair_accuracy": m.get("pair_accuracy"),
                "valid_pair_tie_aware":
                    m["pair_accuracy_tie_aware"]}
            score = m["auc"] + m["pair_accuracy_tie_aware"]
            log(f"probe {variant} l2={l2}: valid AUC {m['auc']} "
                f"pair {m.get('pair_accuracy')} tie-aware "
                f"{m['pair_accuracy_tie_aware']}")
            if best is None or score > best[0]:
                best = (score, variant, l2, w, b, mu, sd, m)
    _, variant, l2, w, b, mu, sd, probe_valid = best
    log(f"selected probe: {variant} l2={l2}")
    for s in data:
        data[s]["chan"]["pretrained"] = probe_logits(
            s, variant, w, b, mu, sd)
    keys = ("token", "struct", "taint", "inter", "pretrained")
    stats = {k: (float(data["valid"]["chan"][k].mean()),
                 float(data["valid"]["chan"][k].std())) for k in keys}

    def blend(split, weights):
        return sum(weights[k] * (data[split]["chan"][k]
                                 - stats[k][0]) / stats[k][1]
                   for k in keys)

    # Blend family: Step 5 ensemble scaled by (1-wp) + wp *
    # pretrained, wp on a 0.01 grid selected on validation only.
    # (A coarse 0.1 simplex grid selected wp=0.0; the pretrained
    # signal is weak, so the honest question is whether a *small*
    # weight helps -- answered on validation, test untouched.)
    e5 = InterModel.load().ens
    base_w = {k: e5[f"w_{k}"]
              for k in ("token", "struct", "taint", "inter")}
    best_blend = None
    for i in range(31):
        wp = i / 100
        weights = {k: round(v * (1 - wp), 10)
                   for k, v in base_w.items()}
        weights["pretrained"] = wp
        m = _metrics(vy, blend("valid", weights), lens=vl)
        score = m["auc"] + m.get("pair_accuracy", 0)
        if best_blend is None or score > best_blend[0]:
            best_blend = (score, weights, m)
    weights = best_blend[1]
    log(f"selected blend {weights}")
    # Step 5 ensemble reconstructed for an honest before/after.
    step5 = {s: sum(e5[f"w_{k}"] * (data[s]["chan"][k]
                                    - e5[f"{k}_mean"])
                    / e5[f"{k}_std"]
                    for k in ("token", "struct", "taint", "inter"))
             for s in data}
    zv, yv = blend("valid", weights), vy.astype(float)
    a, bb = 1.0, 0.0
    for _ in range(50):
        p = 1 / (1 + np.exp(-(a * zv + bb)))
        g = np.array([((p - yv) * zv).sum(), (p - yv).sum()])
        wgt = p * (1 - p) + 1e-9
        H = np.array([[(wgt * zv * zv).sum(), (wgt * zv).sum()],
                      [(wgt * zv).sum(), wgt.sum()]])
        step = np.linalg.solve(H, g)
        a -= step[0]; bb -= step[1]
    pv = 1 / (1 + np.exp(-(a * zv + bb)))
    lo, hi = float(np.quantile(pv, 0.30)), float(np.quantile(pv, 0.70))

    def selective(split):
        z = blend(split, weights)
        p = 1 / (1 + np.exp(-(a * z + bb)))
        y = data[split]["y"]
        keep = (p <= lo) | (p >= hi)
        pred = (p >= 0.5).astype(int)
        return {
            "coverage": round(float(keep.mean()), 4),
            "accuracy_kept": round(
                float((pred[keep] == y[keep]).mean()), 4)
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
        "probe_trials_valid": trials,
        "pretrained_valid": probe_valid,
        "pretrained_test": {**_metrics(
            data["test"]["y"], data["test"]["chan"]["pretrained"],
            lens=data["test"]["lens"]),
            **pair_stats(data["test"]["chan"]["pretrained"])},
        "step5_valid": _metrics(vy, step5["valid"], lens=vl),
        "step5_test": _metrics(data["test"]["y"], step5["test"],
                               lens=data["test"]["lens"]),
        "ensemble_valid": best_blend[2],
        "ensemble_test": _metrics(data["test"]["y"],
                                  blend("test", weights),
                                  lens=data["test"]["lens"]),
        "selective_valid": selective("valid"),
        "selective_test": selective("test"),
        "truncation": {
            s: {"median_codebert_tokens": float(
                    np.median(data[s]["counts"])),
                "frac_over_max_len": round(float(
                    (data[s]["counts"] > MAX_LEN).mean()), 4)}
            for s in data},
    }
    # Unpaired ranking check on a subsample (embedding every unpaired
    # row would take hours on CPU; subsample size is recorded).
    try:
        vrows = _read_jsonl(FULL_DIR / "primevul_valid.jsonl")
        vpos = [r for r in vrows if r["target"] == 1]
        vneg = [r for r in vrows if r["target"] == 0]
        rng = np.random.default_rng(7)
        sel = vpos + [vneg[i] for i in
                      rng.choice(len(vneg), 1500, replace=False)]
        emb, _ = _embed_split(embedder, sel, "unpaired_valid",
                              log=log)
        chan = _channel_logits(sel, "unpaired_valid", log=log)
        X = emb[:, variants[variant]]
        chan["pretrained"] = (np.clip((X - mu) / sd, -5, 5) @ w + b)
        zz = sum(weights[k] * (chan[k] - stats[k][0]) / stats[k][1]
                 for k in keys)
        uy = np.array([r["target"] for r in sel])
        metrics["ensemble_unpaired_valid_subsample"] = _metrics(uy, zz)
        metrics["ensemble_unpaired_valid_subsample"]["rows"] = \
            int(len(sel))
        metrics["pretrained_unpaired_valid_subsample"] = _metrics(
            uy, chan["pretrained"])
    except Exception as exc:
        log(f"unpaired check skipped: {exc}")
    payload = {
        "model": "patchguard-pretrained", "version": 1,
        "parameters": int(len(w) + 1),
        "backbone": {
            "name": "microsoft/codebert-base",
            "parameters": 125_000_000,
            "form": "INT8 ONNX (dynamic quantization), frozen -- "
                    "no fine-tuning",
            "source_repo": CODEBERT_REPO,
            "license": "MIT",
            "weights_in_repo": False,
            "download": "patchguard --download-codebert "
                        "(explicit, sha256-pinned)",
            "max_len_tokens": MAX_LEN,
            "truncation": "top-20 sink/guard-relevant lines, then "
                            "head 96 + tail 96 BPE tokens",
            "embedding": "pooler tanh (768) + masked mean pool "
                         "(768), variant selected on validation",
        },
        "variant": variant,
        "features": f"{len(w)} frozen CodeBERT embedding dims "
                    f"({variant}); no length feature",
        "recipe": {"epochs": epochs, "lr": lr, "l2": l2,
                   "seeds_averaged": seeds,
                   "optimizer": "Adam minibatch (64 pairs)",
                   "pair_weight": pair_w,
                   "loss": "pairwise ranking + BCE, paired PrimeVul "
                           "train, linear probe only",
                   "selection": "variant/L2 and Step5+pretrained blend/"
                                "calibration/abstention on paired "
                                "validation only",
                   "training": "numpy CPU probe; embeddings via "
                               "onnxruntime CPU, cached"},
        "datasets": {s: {"rows": int(len(data[s]["y"])),
                         "vulnerable": int(data[s]["y"].sum())}
                     for s in data},
        "bias": float(b),
        "weights": [round(float(x), 6) for x in w],
        "mu": [float(x) for x in mu],
        "sd": [float(x) for x in sd],
        "ensemble": {
            **{f"w_{k}": weights[k] for k in weights},
            **{f"{k}_mean": stats[k][0] for k in stats},
            **{f"{k}_std": stats[k][1] for k in stats},
            "platt_a": float(a), "platt_b": float(bb),
            "abstain_low": lo, "abstain_high": hi,
        },
        "metrics": metrics,
        "train_seconds": round(time.time() - t0, 1),
    }
    out = ROOT / "models" / MODEL_FILE
    out.write_text(json.dumps(payload))
    log(f"saved {out} ({out.stat().st_size} bytes) variant {variant} "
        f"l2 {l2} weights {weights}")
    log(f"metrics {json.dumps(metrics, indent=2)}")
    return {"status": "ok", "model_file": str(out),
            "parameters": int(len(w) + 1), "variant": variant,
            "metrics": metrics, "ensemble": payload["ensemble"]}
