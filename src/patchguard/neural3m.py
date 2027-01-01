"""PatchGuard Step 2: ~3M-parameter neural model, anti-confusion training.

Why this exists: Step 1 (more unpaired data, 73 hand features) ranked
arbitrary functions well (AUC 0.837) but got *worse* at telling a
vulnerable function from its own fixed version (paired AUC 0.487,
below chance). Experiments for this step showed why: pointwise
training on unpaired data teaches project/style/length shortcuts --
after such pretraining the model scored the fixed version as more
vulnerable than the vulnerable one in ~55-70% of pairs. More data of
the same kind makes the confusion worse, not better.

Anti-confusion design (each piece earned its place in experiments on
the paired validation split; see REAL_DATA_TRAINING.md):
* Direct sparse linear channel over hashed raw+normalised token
  unigrams/bigrams. Within a pair, shared tokens cancel, so pairwise
  training forces weight onto the tokens that actually changed in
  the patch (added bounds/null checks, removed unsafe calls, ...).
* Neural channel: token embeddings + positional + one residual
  depthwise-context conv block + mean pooling, plus the 73
  hand-crafted features through a small MLP.
* Pairwise ranking loss (vulnerable must score above its own fix)
  alongside pointwise BCE on the paired PrimeVul train split.
* Mixed training: paired contrastive batches interleaved with
  length/project-matched unpaired ranking batches (vulnerable vs
  benign from the same project at similar length), pairs
  length-equalised (same token count, same distinct n-gram count)
  and explicit length features removed -- patch length is a
  shortcut (fixed versions are longer; "shorter = vulnerable"
  alone scores 74-77% pair accuracy), not content.
* Pointwise unpaired pretraining and same-project pairwise
  pretraining were both tried and rejected: each drove paired
  accuracy to ~0.30-0.45 while unpaired ranking looked great.
  Masked-token pretraining was too slow on this CPU to finish an
  epoch in reasonable time and is not in the shipped recipe.
* Random-crop augmentation for long functions; head+tail truncation
  at inference.

Parameter count is ~3.00M trainable parameters (exact count and
breakdown are stored in the saved model file; the hashed linear
channel's non-zero count is reported too, since unseen hash buckets
stay at zero).

Honesty rules: chronological PrimeVul splits as published; model
selection/threshold on validation only; test touched once for the
reported numbers; raw data never redistributed (gitignored data/);
weights saved int8-quantised (base64 in JSON) and the quantised
model is what gets evaluated for the headline metrics. Training
needs PyTorch (CPU is fine); inference needs only numpy. The
deterministic rule engine remains the verdict -- this model is a
prioritisation signal.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import pickle
import re
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAIRED_DIR = ROOT / "data" / "real" / "primevul"
FULL_DIR = ROOT / "data" / "real" / "primevul_full"
CACHE_FILE = ROOT / "data" / "real" / "derived3m_v2.pkl"
MODEL_FILE = "patchguard_neural3m.json"

VOCAB = 33680          # hashed token embedding rows
DIM = 64               # embedding width
MAXLEN = 256           # tokens per window (random crop train, head+tail infer)
LIN = 786432           # hashed n-gram linear channel buckets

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


def param_count() -> int:
    emb = VOCAB * DIM
    pos = MAXLEN * DIM
    lin = LIN
    conv = DIM * DIM * 5 + DIM
    hand = 73 * 32 + 32 + 32 * DIM + DIM
    head = (DIM * 2 + 1) * 128 + 128 + 128 + 1
    return emb + pos + lin + conv + hand + head + 1  # + lin_scale


def _h(s: str, mod: int) -> int:
    return int(hashlib.md5(s.encode()).hexdigest()[:8], 16) % mod


def featurize(code: str):
    """Code -> (token ids, linear bucket ids, linear values)."""
    import numpy as np
    code = re.sub(r"//[^\n]*|/\*.*?\*/", " ", code, flags=re.S)
    code = re.sub(r'"(?:\\.|[^"\\])*"', " STR ", code)
    code = re.sub(r"'(?:\\.|[^'\\])'", " CHR ", code)
    raw, norm = [], []
    for t in _TOK.findall(code):
        if t[0].isdigit():
            t = "NUM"
        elif t[0].isalpha() or t[0] == "_":
            t = t.lower()
        raw.append(t)
        norm.append(t if (t in _KEY or t in _API or t.isupper()
                          or not (t[0].isalpha() or t[0] == "_")) else "ID")
    seq = [2 + _h(t, VOCAB - 2) for t in raw]
    cnt: dict[int, int] = {}
    for pref, toks in (("r:", raw), ("n:", norm)):
        feats = [pref + t for t in toks]
        feats += [pref + a + " " + b for a, b in zip(toks, toks[1:])]
        for f in feats:
            k = _h(f, LIN)
            cnt[k] = cnt.get(k, 0) + 1
    idx = np.array(sorted(cnt), dtype=np.int64)
    val = np.log1p(np.array([cnt[i] for i in idx], dtype=np.float32))
    val /= (np.linalg.norm(val) + 1e-9)
    return seq, idx, val.astype(np.float32)


# ------------------------------------------------------------------ datasets
def _read_jsonl(path: Path):
    if not path.exists():
        raise FileNotFoundError(
            f"{path} missing -- download PrimeVul splits first "
            f"(see REAL_DATA_TRAINING.md); training itself is offline")
    return [json.loads(l) for l in path.read_text(errors="replace").splitlines()
            if l.strip()]


def build_datasets(cache: bool = True):
    """Best real dataset per channel, built once and cached (gitignored).

    * paired train/valid/test: vulnerable vs its own fix (contrastive
      signal; the anti-confusion core).
    * pretrain: all vulnerable from full train + 25k same-project
      benign (hard negatives: project identity cannot be the shortcut)
      + all remaining other-project benign. Any function appearing in
      paired valid/test is excluded (leakage guard).
    * uvalid: full-valid positives + 6k benign (ranking check only).
    """
    if cache and CACHE_FILE.exists():
        return pickle.loads(CACHE_FILE.read_bytes())
    import numpy as np
    from .realtrain import extract_real_features
    rng = np.random.default_rng(7)
    paired = {s: _read_jsonl(PAIRED_DIR / f"primevul_{s}_paired.jsonl")
              for s in ("train", "valid", "test")}
    banned = {str(r.get("func_hash")) for s in ("valid", "test")
              for r in paired[s]}
    rows = _read_jsonl(FULL_DIR / "primevul_train.jsonl")
    pos = [r for r in rows if r["target"] == 1
           and str(r.get("func_hash")) not in banned]
    posproj = {r["project"] for r in pos}
    neg_same = [r for r in rows if r["target"] == 0
                and r["project"] in posproj
                and str(r.get("func_hash")) not in banned]
    neg_other = [r for r in rows if r["target"] == 0
                 and r["project"] not in posproj
                 and str(r.get("func_hash")) not in banned]
    sel = pos + [neg_same[i] for i in rng.choice(len(neg_same), 25000,
                                                 replace=False)] + neg_other
    rng.shuffle(sel)
    vrows = _read_jsonl(FULL_DIR / "primevul_valid.jsonl")
    vpos = [r for r in vrows if r["target"] == 1]
    vneg = [r for r in vrows if r["target"] == 0]
    sets = {"pretrain": sel, "train": paired["train"],
            "valid": paired["valid"], "test": paired["test"],
            "uvalid": vpos + [vneg[i] for i in
                              rng.choice(len(vneg), 6000, replace=False)]}
    data = {}
    for name, rs in sets.items():
        seqs, lins, vals, hands = [], [], [], []
        for r in rs:
            s, i, v = featurize(r["func"])
            seqs.append(s); lins.append(i); vals.append(v)
            hands.append(extract_real_features(r["func"]))
        data[name] = {"seq": seqs, "lin": lins, "val": vals,
                      "hand": np.array(hands, dtype=np.float32),
                      "y": np.array([r["target"] for r in rs]),
                      "project": [r.get("project", "?") for r in rs]}
    mu = data["pretrain"]["hand"].mean(0)
    sd = data["pretrain"]["hand"].std(0) + 1e-6
    for name in data:
        data[name]["hand"] = np.clip((data[name]["hand"] - mu) / sd,
                                     -5, 5).astype(np.float32)
        # Explicit length features removed: patch length is a shortcut
        # (fixed versions are longer), not vulnerability content.
        data[name]["hand"][:, [0, 21, 26, 27]] = 0
    data["_hand_mu"] = mu; data["_hand_sd"] = sd
    if cache:
        CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
        CACHE_FILE.write_bytes(pickle.dumps(data))
    return data


# ------------------------------------------------------------------ metrics
def _auc(y, s) -> float:
    import numpy as np
    order = np.argsort(s); ranks = np.empty(len(s))
    ranks[order] = np.arange(1, len(s) + 1)
    pos = y == 1
    return float((ranks[pos].sum() - pos.sum() * (pos.sum() + 1) / 2)
                 / (pos.sum() * (~pos).sum()))


def _metrics(y, s, threshold: float = 0.0) -> dict:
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
    return out


# ------------------------------------------------------------------ torch model
def _torch_model():
    import torch
    import torch.nn as nn
    import torch.nn.functional as F

    class Hybrid(nn.Module):
        def __init__(self):
            super().__init__()
            self.emb = nn.Embedding(VOCAB, DIM, padding_idx=0)
            self.pos = nn.Embedding(MAXLEN, DIM)
            self.lin = nn.EmbeddingBag(LIN, 1, mode="sum")
            nn.init.zeros_(self.lin.weight)
            self.conv = nn.Conv1d(DIM, DIM, 5, padding=2)
            self.hand = nn.Sequential(nn.Linear(73, 32), nn.GELU(),
                                      nn.Linear(32, DIM))
            self.head = nn.Sequential(nn.Linear(DIM * 2 + 1, 128), nn.GELU(),
                                      nn.Dropout(0.12), nn.Linear(128, 1))
            self.lin_scale = nn.Parameter(torch.tensor(1.0))

        def encode(self, x, mask):
            e = self.emb(x) + self.pos(torch.arange(x.shape[1]))[None]
            h = e + F.gelu(self.conv(e.transpose(1, 2))).transpose(1, 2)
            return (h * mask[:, :, None]).sum(1) / \
                mask.sum(1, keepdim=True).clamp(min=1)

        def forward(self, x, mask, lin_idx, lin_off, lin_val, hand):
            pooled = self.encode(x, mask)
            lin = self.lin(lin_idx, lin_off, per_sample_weights=lin_val)
            z = torch.cat([pooled, self.hand(hand), lin * self.lin_scale], 1)
            return self.head(z).squeeze(-1) + lin.squeeze(-1) * self.lin_scale

    return Hybrid()


def _collate(d, idx, random_crop=False, rng=None):
    import numpy as np
    import torch
    seqs = []
    for i in idx:
        s = d["seq"][i]
        if len(s) > MAXLEN:
            if random_crop:
                st = int(rng.integers(0, len(s) - MAXLEN + 1))
                s = s[st:st + MAXLEN]
            else:
                s = s[:MAXLEN // 2] + s[-MAXLEN // 2:]
        seqs.append(s)
    L = max(1, max(len(s) for s in seqs))
    arr = np.zeros((len(seqs), L), dtype=np.int64)
    mask = np.zeros((len(seqs), L), dtype=bool)
    for i, s in enumerate(seqs):
        arr[i, :len(s)] = s; mask[i, :len(s)] = True
    lin_idx = np.concatenate([d["lin"][i] for i in idx])
    lin_val = np.concatenate([d["val"][i] for i in idx])
    off = np.zeros(len(idx), dtype=np.int64); c = 0
    for j, i in enumerate(idx):
        off[j] = c; c += len(d["lin"][i])
    return (torch.tensor(arr), torch.tensor(mask), torch.tensor(lin_idx),
            torch.tensor(off), torch.tensor(lin_val),
            torch.tensor(d["hand"][idx]))


def _evaluate_torch(model, d):
    import numpy as np
    import torch
    model.eval(); out = []
    with torch.no_grad():
        for s in range(0, len(d["y"]), 128):
            idx = np.arange(s, min(s + 128, len(d["y"])))
            out.extend(model(*_collate(d, idx)).numpy())
    return np.array(out)


def _run_epochs(model, d, epochs, lr, pair_w=0.0, paired=False,
                valid=None, wd=0.01, label="", log=print):
    import numpy as np
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    rng = np.random.default_rng(1)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=wd)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)
    best = None
    for ep in range(epochs):
        model.train(); t0 = time.time()
        if paired:
            order = rng.permutation(len(d["y"]) // 2)
            batches = [np.concatenate([order[s:s + 32] * 2,
                                       order[s:s + 32] * 2 + 1])
                       for s in range(0, len(order), 32)]
        else:
            order = rng.permutation(len(d["y"]))
            batches = [order[s:s + 64] for s in range(0, len(order), 64)]
        tot = 0.0
        for idx in batches:
            logits = model(*_collate(d, idx, random_crop=True, rng=rng))
            yy = torch.tensor(d["y"][idx], dtype=torch.float32)
            loss = F.binary_cross_entropy_with_logits(logits, yy)
            if pair_w and paired:
                k = len(idx) // 2
                loss = loss + pair_w * F.softplus(
                    -(logits[:k] - logits[k:])).mean()
            opt.zero_grad(); loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0); opt.step()
            tot += float(loss.detach())
        sched.step()
        msg = f"{label} ep{ep + 1} loss{tot:.1f} {time.time() - t0:.0f}s"
        if valid is not None:
            m = _metrics(valid["y"], _evaluate_torch(model, valid))
            msg += f" validAUC{m['auc']:.4f} pairAcc{m.get('pair_accuracy', 0):.4f}"
            score = m["auc"] + m.get("pair_accuracy", 0)
            if best is None or score > best[0]:
                best = (score, m, {k: v.clone()
                                   for k, v in model.state_dict().items()})
        log(msg)
    return best


def _mlm_pretrain(model, d, epochs=2, lr=1e-3, log=print):
    """Masked-token modelling on real code: no labels, so no
    project/label shortcut can be learned."""
    import numpy as np
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    rng = np.random.default_rng(3)
    params = (list(model.emb.parameters()) + list(model.pos.parameters())
              + list(model.conv.parameters()))
    opt = torch.optim.AdamW(params, lr=lr, weight_decay=0.01)
    for ep in range(epochs):
        model.train(); order = rng.permutation(len(d["y"]))
        tot = nb = 0; t0 = time.time()
        for s in range(0, len(order), 64):
            idx = order[s:s + 64]
            xb, mb = _collate(d, idx, random_crop=True, rng=rng)[:2]
            sel_mask = (torch.rand_like(xb, dtype=torch.float32) < 0.15) & mb
            labels = xb.clone()
            xin = xb.clone(); xin[sel_mask] = 1  # mask token
            e = model.emb(xin) + model.pos(torch.arange(xin.shape[1]))[None]
            h = e + F.gelu(model.conv(e.transpose(1, 2))).transpose(1, 2)
            sel = sel_mask.reshape(-1)
            logits = h.reshape(-1, DIM)[sel] @ model.emb.weight.T
            loss = F.cross_entropy(logits, labels.reshape(-1)[sel])
            opt.zero_grad(); loss.backward()
            nn.utils.clip_grad_norm_(params, 1.0); opt.step()
            tot += float(loss.detach()); nb += 1
        log(f"mlm ep{ep + 1} loss{tot / max(nb, 1):.3f} {time.time() - t0:.0f}s")


def _sameproj_pretrain(model, d, epochs=2, lr=7e-4, log=print):
    """Pairwise ranking vulnerable vs benign from the SAME project."""
    import collections
    import numpy as np
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    rng = np.random.default_rng(4)
    by_proj = collections.defaultdict(list)
    for i, (p, y) in enumerate(zip(d["project"], d["y"])):
        if y == 0:
            by_proj[p].append(i)
    pos = [i for i, y in enumerate(d["y"])
           if y == 1 and by_proj.get(d["project"][i])]
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    for ep in range(epochs):
        model.train(); order = rng.permutation(len(pos)); tot = 0.0
        t0 = time.time()
        for s in range(0, len(order), 32):
            pb = [pos[i] for i in order[s:s + 32]]
            nb_ = [by_proj[d["project"][i]][
                       rng.integers(len(by_proj[d["project"][i]]))]
                   for i in pb]
            idx = np.array(pb + nb_)
            logits = model(*_collate(d, idx, random_crop=True, rng=rng))
            k = len(pb)
            loss = F.softplus(-(logits[:k] - logits[k:])).mean() \
                + 0.25 * F.binary_cross_entropy_with_logits(
                    logits, torch.tensor(d["y"][idx], dtype=torch.float32))
            opt.zero_grad(); loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0); opt.step()
            tot += float(loss.detach())
        log(f"sameproj ep{ep + 1} loss{tot:.1f} {time.time() - t0:.0f}s")



def _collate_eq(d, pairs, rng):
    """Length-equalised pair batch: both sides cropped to the same
    token count and same distinct n-gram count, so length cannot be
    the discriminating shortcut."""
    import numpy as np
    import torch
    idx, seqs, lins, vals = [], [], [], []
    for a, b in pairs:
        L = min(len(d["seq"][a]), len(d["seq"][b]), MAXLEN)
        for i in (a, b):
            s = d["seq"][i]
            if len(s) > L:
                st = int(rng.integers(0, len(s) - L + 1)); s = s[st:st + L]
            seqs.append(s); idx.append(i)
        k = min(len(d["lin"][a]), len(d["lin"][b]))
        for i in (a, b):
            li, lv = d["lin"][i], d["val"][i]
            if len(li) > k:
                sel = np.sort(rng.choice(len(li), k, replace=False))
                li, lv = li[sel], lv[sel]
                lv = lv / (np.linalg.norm(lv) + 1e-9)
            lins.append(li); vals.append(lv)
    order = list(range(0, len(idx), 2)) + list(range(1, len(idx), 2))
    idx = [idx[i] for i in order]; seqs = [seqs[i] for i in order]
    lins = [lins[i] for i in order]; vals = [vals[i] for i in order]
    L = max(1, max(len(s) for s in seqs))
    arr = np.zeros((len(seqs), L), dtype=np.int64)
    mask = np.zeros((len(seqs), L), dtype=bool)
    for i, s in enumerate(seqs):
        arr[i, :len(s)] = s; mask[i, :len(s)] = True
    off = np.zeros(len(idx), dtype=np.int64); c = 0
    for j in range(len(idx)):
        off[j] = c; c += len(lins[j])
    return (torch.tensor(arr), torch.tensor(mask),
            torch.tensor(np.concatenate(lins)), torch.tensor(off),
            torch.tensor(np.concatenate(vals)),
            torch.tensor(d["hand"][idx])), np.array(idx)


def _matched_pairs(d, rng):
    """Vulnerable vs benign from same project, closest length."""
    import collections
    import numpy as np
    by = collections.defaultdict(list)
    lens = np.array([len(s) for s in d["seq"]])
    for i, (p, y) in enumerate(zip(d["project"], d["y"])):
        if y == 0:
            by[p].append(i)
    pairs = []
    for i, y in enumerate(d["y"]):
        if y != 1 or not by.get(d["project"][i]):
            continue
        cand = np.array(by[d["project"][i]])
        dl = np.abs(np.log((lens[cand] + 1) / (lens[i] + 1)))
        near = cand[np.argsort(dl)[:20]]
        pairs.append((i, int(near[rng.integers(len(near))])))
    return pairs


def _train_mixed(model, data, epochs=14, lr=8e-4, pair_w=3.0, log=print):
    """Mixed anti-confusion training: paired contrastive batches +
    length/project-matched unpaired ranking batches, interleaved.
    Selection score = paired-valid AUC + pair accuracy + unpaired
    ranking AUC, so no task may be solved by confusing the other."""
    import numpy as np
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    rng = np.random.default_rng(0)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=epochs)
    best = None
    for ep in range(epochs):
        model.train(); t0 = time.time(); tot = 0.0
        porder = rng.permutation(len(data["train"]["y"]) // 2)
        pbatches = [[(int(i * 2), int(i * 2 + 1))
                     for i in porder[s:s + 32]]
                    for s in range(0, len(porder), 32)]
        mp = _matched_pairs(data["pretrain"], rng); rng.shuffle(mp)
        mbatches = [mp[s:s + 32] for s in range(0, len(mp), 32)]
        batches = [("p", b) for b in pbatches] + [("u", b) for b in mbatches]
        rng.shuffle(batches)
        for kind, pairs in batches:
            d = data["train"] if kind == "p" else data["pretrain"]
            xb, idx = _collate_eq(d, pairs, rng)
            logits = model(*xb); k = len(pairs)
            yy = torch.tensor(d["y"][idx], dtype=torch.float32)
            loss = F.binary_cross_entropy_with_logits(logits, yy) \
                + pair_w * F.softplus(-(logits[:k] - logits[k:])).mean()
            opt.zero_grad(); loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), 1.0); opt.step()
            tot += float(loss.detach())
        sched.step()
        vm = _metrics(data["valid"]["y"],
                      _evaluate_torch(model, data["valid"]))
        uauc = _auc(data["uvalid"]["y"],
                    _evaluate_torch(model, data["uvalid"]))
        log(f"mixed ep{ep + 1} loss{tot:.0f} {time.time() - t0:.0f}s "
            f"validAUC{vm['auc']:.4f} pairAcc{vm.get('pair_accuracy', 0):.4f} "
            f"uvalidAUC{uauc:.4f}")
        score = vm["auc"] + vm.get("pair_accuracy", 0) + uauc
        if best is None or score > best[0]:
            best = (score, {k: v.clone()
                            for k, v in model.state_dict().items()})
    return best

# ------------------------------------------------------------------ quantisation
def _quantize(state: dict) -> dict:
    """int8 per-row for large tables, float16 for the rest; base64 JSON."""
    import numpy as np
    out = {}
    for name, tensor in state.items():
        a = tensor.detach().cpu().numpy().astype(np.float32)
        if a.size >= 4096:
            # Block scales: a (786432, 1) table would otherwise need
            # one JSON float scale per weight.
            if a.ndim > 1 and a.shape[1] >= 16:
                flat = a.reshape(a.shape[0], -1)
            else:
                flat = a.reshape(-1, 1024) if a.size % 1024 == 0 \
                    else a.reshape(1, -1)
            scale = np.maximum(np.abs(flat).max(axis=1), 1e-12) / 127.0
            q = np.clip(np.round(flat / scale[:, None]), -127, 127).astype(np.int8)
            out[name] = {"dtype": "int8", "shape": list(a.shape),
                         "scale": [float(x) for x in scale],
                         "data": base64.b64encode(q.tobytes()).decode()}
        else:
            out[name] = {"dtype": "float16", "shape": list(a.shape),
                         "data": base64.b64encode(
                             a.astype(np.float16).tobytes()).decode()}
    return out


def _dequantize(weights: dict) -> dict:
    import numpy as np
    out = {}
    for name, w in weights.items():
        raw = base64.b64decode(w["data"])
        if w["dtype"] == "int8":
            q = np.frombuffer(raw, dtype=np.int8).astype(np.float32)
            scale = np.array(w["scale"], dtype=np.float32)
            rows = len(scale)
            q = q.reshape(rows, -1) * scale[:, None]
            out[name] = q.reshape(w["shape"])
        else:
            out[name] = np.frombuffer(raw, dtype=np.float16) \
                .astype(np.float32).reshape(w["shape"])
    return out


# ------------------------------------------------------------------ inference
class Neural3M:
    """numpy-only inference from the quantised saved weights."""

    def __init__(self, payload: dict):
        import numpy as np
        self.meta = {k: v for k, v in payload.items() if k != "weights"}
        self.w = _dequantize(payload["weights"])
        self.mu = np.array(payload["hand_mu"], dtype=np.float32)
        self.sd = np.array(payload["hand_sd"], dtype=np.float32)
        self.threshold = float(payload.get("threshold_logit", 0.0))

    @classmethod
    def load(cls, path=None):
        p = Path(path) if path else ROOT / "models" / MODEL_FILE
        return cls(json.loads(p.read_text()))

    def logit_from_features(self, seq, lin_idx, lin_val, hand) -> float:
        import numpy as np
        seq = list(seq)
        if len(seq) > MAXLEN:
            seq = seq[:MAXLEN // 2] + seq[-MAXLEN // 2:]
        if not seq:
            seq = [0]
        e = self.w["emb.weight"][seq] + self.w["pos.weight"][:len(seq)]
        padded = np.pad(e, ((2, 2), (0, 0)))
        conv_w = self.w["conv.weight"]  # (DIM, DIM, 5)
        conv = np.zeros_like(e)
        for k in range(5):
            conv += padded[k:k + len(seq)] @ conv_w[:, :, k].T
        conv += self.w["conv.bias"]
        gelu = lambda z: z * 0.5 * (1 + np.tanh(  # noqa: E731
            0.7978845608 * (z + 0.044715 * z ** 3)))
        pooled = (e + gelu(conv)).mean(0)
        z = gelu(hand @ self.w["hand.0.weight"].T + self.w["hand.0.bias"])
        hand_out = z @ self.w["hand.2.weight"].T + self.w["hand.2.bias"]
        lin = float(self.w["lin.weight"].reshape(-1)[lin_idx] @ lin_val) \
            if len(lin_idx) else 0.0
        scale = float(self.w["lin_scale"].reshape(-1)[0])
        feat = np.concatenate([pooled, hand_out, [lin * scale]])
        z = gelu(feat @ self.w["head.0.weight"].T + self.w["head.0.bias"])
        out = float(z @ self.w["head.3.weight"].reshape(-1)
                    + self.w["head.3.bias"][0])
        return out + lin * scale

    def logit(self, code: str) -> float:
        import numpy as np
        from .realtrain import extract_real_features
        seq, lin_idx, lin_val = featurize(code)
        hand = np.clip((np.array(extract_real_features(code),
                                 dtype=np.float32) - self.mu) / self.sd,
                       -5, 5)
        hand[[0, 21, 26, 27]] = 0  # length features removed (see training)
        return self.logit_from_features(seq, lin_idx, lin_val, hand)

    def predict(self, code: str) -> dict:
        logit = self.logit(code)
        prob = 1.0 / (1.0 + math.exp(-max(min(logit, 30), -30)))
        return {"probability_vulnerable": round(prob, 4), "logit": round(logit, 4),
                "flagged": logit >= self.threshold,
                "model": "patchguard-neural3m",
                "parameters": self.meta.get("parameters"),
                "note": "prioritisation signal only; rule engine decides"}


def predict_neural3m(code: str, path=None) -> dict:
    return Neural3M.load(path).predict(code)


# ------------------------------------------------------------------ training
def train_neural3m(pretrain: str = "mixed", epochs: int = 14,
                   seed: int = 0, log=print) -> dict:
    """Train the ~3M model; save quantised weights + honest metrics.

    Requires PyTorch for training only. Datasets are built from the
    already-downloaded PrimeVul splits (offline).
    """
    try:
        import torch
    except ImportError as exc:
        raise RuntimeError(
            "training the neural3m model needs PyTorch (CPU): "
            "pip install torch --index-url https://download.pytorch.org/whl/cpu"
        ) from exc
    import numpy as np
    torch.set_num_threads(os.cpu_count() or 4)
    t0 = time.time()
    data = build_datasets()
    torch.manual_seed(seed)
    model = _torch_model()
    n_params = sum(p.numel() for p in model.parameters())
    log(f"parameters {n_params}")
    best = _train_mixed(model, data, epochs=epochs, log=log)
    model.load_state_dict(best[1])
    # threshold from validation only (Youden's J on logits)
    vs = _evaluate_torch(model, data["valid"]); vy = data["valid"]["y"]
    cand = np.quantile(vs, np.linspace(0.05, 0.95, 91))
    threshold = float(max(cand, key=lambda t:
                          ((vs >= t) & (vy == 1)).mean()
                          - ((vs >= t) & (vy == 0)).mean()))
    state = {k: v.clone() for k, v in model.state_dict().items()}
    payload = {
        "model": "patchguard-neural3m", "version": 1,
        "parameters": int(n_params),
        "parameter_breakdown": {
            "token_embedding": VOCAB * DIM, "positional": MAXLEN * DIM,
            "hashed_ngram_linear": LIN,
            "conv": DIM * DIM * 5 + DIM,
            "hand_mlp": 73 * 32 + 32 + 32 * DIM + DIM,
            "head": (DIM * 2 + 1) * 128 + 128 + 128 + 1, "lin_scale": 1},
        "lin_nonzero": int((state["lin.weight"].abs() > 1e-9).sum()),
        "vocab": VOCAB, "dim": DIM, "maxlen": MAXLEN, "lin_buckets": LIN,
        "recipe": {"pretrain": pretrain, "paired_epochs": epochs,
                   "pair_weight": 3.0, "seed": seed,
                   "pointwise_unpaired_pretrain": "not used (causes "
                   "paired confusion; see REAL_DATA_TRAINING.md)",
                   "mixed": "paired contrastive + length/project-"
                   "matched unpaired ranking, length-equalised pairs, "
                   "explicit length features removed"},
        "datasets": {name: {"rows": int(len(data[name]["y"])),
                            "vulnerable": int(data[name]["y"].sum())}
                     for name in ("pretrain", "train", "valid", "test",
                                  "uvalid")},
        "threshold_logit": threshold,
        "hand_mu": [float(x) for x in data["_hand_mu"]],
        "hand_sd": [float(x) for x in data["_hand_sd"]],
        "weights": _quantize(state),
    }
    # Headline metrics from the QUANTISED saved model (numpy inference),
    # so the reported numbers are exactly what ships.
    shipped = Neural3M(payload)
    metrics = {}
    for name in ("valid", "test", "uvalid"):
        d = data[name]
        scores = np.array([shipped.logit_from_features(
            d["seq"][i], d["lin"][i], d["val"][i], d["hand"][i])
            for i in range(len(d["y"]))])
        metrics[name] = _metrics(d["y"], scores, threshold)
        if name in ("valid", "test"):
            import numpy as _np
            lens = _np.array([len(x) for x in d["seq"]])
            dl = _np.abs(lens[0::2] - lens[1::2])
            for thr in (10, 25):
                sel = dl <= thr
                metrics[name][f"pair_accuracy_dlen_le_{thr}"] = round(
                    float(_np.mean(scores[0::2][sel] > scores[1::2][sel])), 4)
                metrics[name][f"pairs_dlen_le_{thr}"] = int(sel.sum())
    payload["metrics_quantised"] = metrics
    payload["train_seconds"] = round(time.time() - t0, 1)
    out = ROOT / "models" / MODEL_FILE
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload))
    log(f"saved {out} ({out.stat().st_size} bytes) metrics {metrics}")
    return {"status": "ok", "model_file": str(out),
            "parameters": int(n_params), "metrics": metrics,
            "threshold_logit": threshold}
