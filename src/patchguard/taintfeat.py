"""PatchGuard Step 4: intra-procedural data-flow / taint channel.

Steps 2-3 see tokens and sink/guard *counts*, but neither follows a
value: ``strcpy(buf, x)`` is only dangerous if ``x`` is attacker
controlled and was not bounds-checked on the way. This module does a
real (if deliberately small) taint analysis of a single function:

* sources -- function parameters, argv, and input calls
  (recv/read/fgets/scanf/copy_from_user/getenv/...);
* propagation -- assignments (with kill on clean reassignment),
  aliasing, arithmetic, casts, dereference/index, struct fields
  (tracked by base variable) and call returns, iterated to a
  fixpoint so loops/back-edges propagate;
* sanitizers/guards -- bounds/NULL/length checks on the tainted
  variable itself in an ``if``, clamp/min, and
  validate/sanitize/check-style calls;
* sinks -- unbounded copy, format string, memcpy family, command
  execution, allocation size, tainted index/dereference, free,
  and return, each recorded as sanitised or not at that program
  point, with the source->sink flow for a human to read.

The 84 taint features (no length feature) train a small pairwise
channel exactly like Step 3, then a token+structural+taint blend,
Platt calibration and abstention band are selected on paired
validation only. Honest scope: intra-procedural, name-based,
no pointer-alias or inter-procedural analysis -- a prioritisation
signal and an explainable flow report, never a verdict. The
deterministic rule engine still decides.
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
MODEL_FILE = "patchguard_taint.json"

_IDENT = re.compile(r"[A-Za-z_]\w*")
_KEYWORDS = {
    "if", "else", "for", "while", "do", "switch", "case", "return",
    "sizeof", "break", "continue", "goto", "struct", "union", "enum",
    "typedef", "static", "const", "volatile", "unsigned", "signed",
    "void", "char", "short", "int", "long", "float", "double", "bool",
    "size_t", "ssize_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "int8_t", "int16_t", "int32_t", "int64_t", "NULL", "nullptr",
    "true", "false", "new", "delete", "this",
}
_SOURCE_CALLS = [
    "recv", "recvfrom", "read", "fread", "fgets", "gets", "scanf",
    "sscanf", "fscanf", "copy_from_user", "get_user", "getenv",
    "readline", "getline", "input", "request", "get_param",
    "getenv_s", "arc4random", "getrandom",
]
_SANITIZER_CALLS = re.compile(
    r"\b(?:validate|sanitize|sanitise|check|verify|escape|encode|"
    r"clamp|min|max|bound|range_check|is_valid|filter)\w*\s*\(")
_SINKS = {
    "copy": ["strcpy", "strcat", "gets", "stpcpy", "wcscpy"],
    "format": ["sprintf", "vsprintf", "printf", "fprintf", "snprintf"],
    "mem": ["memcpy", "memmove", "memset", "bcopy", "copy_to_user"],
    "exec": ["system", "popen", "execl", "execv", "execve", "execvp"],
    "alloc": ["malloc", "calloc", "realloc", "alloca", "kmalloc",
              "kzalloc", "vmalloc", "new"],
    "free": ["free", "kfree", "vfree"],
}
_SINK_NAMES = ["strcpy", "strcat", "sprintf", "memcpy", "memmove",
               "system", "popen", "malloc", "alloca", "free", "gets",
               "scanf"]
_CATEGORIES = ["copy", "format", "mem", "exec", "alloc", "index_deref",
               "free", "ret"]


def _clean(code: str) -> str:
    code = re.sub(r"//[^\n]*|/\*.*?\*/", " ", code, flags=re.S)
    code = re.sub(r'"(?:\\.|[^"\\])*"', '""', code)
    code = re.sub(r"'(?:\\.|[^'\\])'", "' '", code)
    return code


def _params(code: str):
    """(name, is_pointer) for the first function signature found."""
    m = re.search(r"\b\w+\s*\(([^;{}]*)\)\s*\{", code)
    if not m or not m.group(1).strip() or m.group(1).strip() == "void":
        return []
    out = []
    for part in m.group(1).split(","):
        ids = [i for i in _IDENT.findall(part) if i not in _KEYWORDS]
        if ids:
            out.append((ids[-1], "*" in part or "[" in part))
    return out


def _vars_in(expr: str):
    return [i for i in _IDENT.findall(expr) if i not in _KEYWORDS]


def taint_analysis(code: str) -> dict:
    """Run taint tracking; return flows + state (explainable output)."""
    c = _clean(code)
    params = _params(c)
    # Analyse the body only: `char *s` in the signature is a
    # declaration, not a dereference sink.
    brace = c.find("{")
    if brace != -1:
        c = "\n" * c[:brace].count("\n") + c[brace:]
    # Statements with 1-based line numbers; split on ; and braces.
    stmts = []
    for ln, line in enumerate(c.splitlines(), 1):
        for part in re.split(r"[;{}]", line):
            if part.strip():
                stmts.append((ln, part.strip()))
    tainted = {}          # var -> {"origin": str, "hops": int}
    for name, _ptr in params:
        tainted[name] = {"origin": "parameter", "hops": 0}
    if "argv" in c:
        tainted["argv"] = {"origin": "argv", "hops": 0}
    guarded, sanitized, freed = set(), set(), set()
    events, seen_events = [], set()
    stats = {"propagate": 0, "alias": 0, "arith": 0, "call": 0,
             "kill": 0, "guards": 0, "sanitizer_calls": 0,
             "source_calls": 0, "use_after_free": 0,
             "tainted_condition": 0, "length_check": 0,
             "null_check": 0, "bounds_check": 0, "clamp": 0,
             "cast": 0, "sizeof_guard": 0, "early_return_guard": 0,
             "loop_bound": 0}
    assign_re = re.compile(
        r"^(?:[\w\s\*]+?\s)?\*?\s*([A-Za-z_]\w*)\s*(?:\[[^\]]*\]|"
        r"->\s*\w+|\.\s*\w+)?\s*(\+?=|<<=|>>=|\|=|&=)\s*(.+)$")

    def record(ln, cat, sink, var, ok):
        key = (ln, cat, sink, var)
        if key in seen_events:
            return
        seen_events.add(key)
        info = tainted.get(var, {})
        events.append({"line": ln, "category": cat, "sink": sink,
                       "variable": var, "sanitised": bool(ok),
                       "origin": info.get("origin", "parameter"),
                       "hops": info.get("hops", 0)})

    # Two passes: second pass lets loop back-edges reach sinks.
    for _pass in range(2):
        for ln, st in stmts:
            low = st.lower()
            used = _vars_in(st)
            t_used = [v for v in used if v in tainted]
            if any(v in freed for v in used) and "free" not in low:
                stats["use_after_free"] += 1
            # --- guards / sanitizers on the tainted variable itself
            if re.search(r"\bif\s*\(", st) and t_used:
                stats["tainted_condition"] += 1
                cond = st[st.find("("):]
                is_guard = bool(re.search(
                    r"==|!=|<=|>=|<|>|NULL|nullptr|strlen|sizeof|"
                    r"!\s*\w", cond))
                if is_guard:
                    stats["guards"] += 1
                    guarded.update(t_used)
                    if "strlen" in cond or "strnlen" in cond:
                        stats["length_check"] += 1
                    if "NULL" in cond or "nullptr" in cond:
                        stats["null_check"] += 1
                    if re.search(r"<=|>=|<|>", cond):
                        stats["bounds_check"] += 1
                    if "sizeof" in cond:
                        stats["sizeof_guard"] += 1
            if _SANITIZER_CALLS.search(st) and t_used:
                stats["sanitizer_calls"] += 1
                sanitized.update(t_used)
                guarded.update(t_used)
                if re.search(r"\b(?:min|max|clamp)\w*\s*\(", st):
                    stats["clamp"] += 1
            # --- sources: input call taints its buffer arguments
            for call in _SOURCE_CALLS:
                if re.search(r"\b" + call + r"\s*\(", low):
                    stats["source_calls"] += 1
                    for v in used:
                        if v not in tainted and v != call:
                            tainted[v] = {"origin": call, "hops": 1}
                    break
            # --- sinks (state at this program point)
            for cat, names in _SINKS.items():
                for name in names:
                    if re.search(r"\b" + name + r"\s*\(", low) or (
                            name == "new" and re.search(r"\bnew\b", low)):
                        for v in t_used:
                            ok = v in guarded or v in sanitized
                            # Safe-format with sizeof bound is guarded.
                            if name == "snprintf" and "sizeof" in low:
                                ok = True
                            record(ln, cat, name, v, ok)
                        if cat == "free":
                            freed.update(t_used)
            for name in ("strncpy", "strncat", "snprintf", "vsnprintf",
                         "strlcpy", "strlcat", "memcpy_s"):
                if re.search(r"\b" + name + r"\s*\(", low):
                    for v in t_used:
                        record(ln, "copy", name, v, True)
            for v in t_used:
                ok = v in guarded or v in sanitized
                if re.search(r"\[\s*[^]]*\b" + re.escape(v) + r"\b", st):
                    record(ln, "index_deref", "index[]", v, ok)
                if re.search(r"\*\s*" + re.escape(v) + r"\b|"
                             + re.escape(v) + r"\s*->", st):
                    record(ln, "index_deref", "deref", v, ok)
            if re.search(r"\breturn\b", st):
                for v in t_used:
                    record(ln, "ret", "return", v,
                           v in guarded or v in sanitized)
            if re.search(r"\b(?:for|while)\s*\(", st) and t_used:
                stats["loop_bound"] += 1
            # --- propagation
            m = assign_re.match(st)
            if m and not re.search(r"==|!=|<=|>=", st.split("=")[0]):
                lhs, op, rhs = m.group(1), m.group(2), m.group(3)
                rhs_t = [v for v in _vars_in(rhs) if v in tainted]
                rhs_source = any(
                    re.search(r"\b" + s + r"\s*\(", rhs.lower())
                    for s in _SOURCE_CALLS)
                if rhs_t or rhs_source:
                    hops = max([tainted[v]["hops"] for v in rhs_t],
                               default=0) + 1
                    origin = (tainted[rhs_t[0]]["origin"] if rhs_t
                              else "input-call")
                    if lhs not in tainted:
                        stats["propagate"] += 1
                    tainted[lhs] = {"origin": origin, "hops": hops}
                    if re.fullmatch(r"\s*\*?\s*\w+\s*", rhs):
                        stats["alias"] += 1
                    if re.search(r"[+\-*/%<>]", rhs):
                        stats["arith"] += 1
                    if "(" in rhs:
                        stats["call"] += 1
                    if re.search(r"\(\s*(?:unsigned\s+)?\w+\s*\*?\s*\)",
                                 rhs):
                        stats["cast"] += 1
                    if _SANITIZER_CALLS.search(rhs):
                        sanitized.add(lhs)
                        guarded.add(lhs)
                    freed.discard(lhs)
                elif op == "=" and lhs in tainted:
                    # Clean reassignment kills taint.
                    del tainted[lhs]
                    guarded.discard(lhs)
                    sanitized.discard(lhs)
                    stats["kill"] += 1
    if re.search(r"\bif\s*\([^)]*\)\s*return\b", c):
        stats["early_return_guard"] = 1
    return {"params": params, "tainted": tainted, "guarded": guarded,
            "sanitized": sanitized, "freed": freed, "events": events,
            "stats": stats, "statements": len(stmts)}


def taint_features(code: str) -> list[float]:
    """84 data-flow/taint features; no raw length feature."""
    a = taint_analysis(code)
    ev, st = a["events"], a["stats"]
    unsan = [e for e in ev if not e["sanitised"]]
    san = [e for e in ev if e["sanitised"]]
    feats = []
    for cat in _CATEGORIES:                      # 16
        feats.append(sum(1 for e in unsan if e["category"] == cat))
        feats.append(sum(1 for e in san if e["category"] == cat))
    hops = [e["hops"] for e in ev] or [0]
    feats += [
        len(a["params"]),
        sum(1 for _n, p in a["params"] if p),
        sum(1 for _n, p in a["params"] if not p),
        len(a["tainted"]), len(a["guarded"]), len(a["sanitized"]),
        len(ev), len(unsan), len(san),
        len(unsan) / (len(ev) + 1), len(san) / (len(ev) + 1),
        1.0 if unsan else 0.0,
        max(hops), sum(hops) / len(hops),
        st["propagate"], st["alias"], st["arith"], st["call"],
        st["kill"], st["guards"], st["sanitizer_calls"],
        st["source_calls"], st["use_after_free"],
        st["tainted_condition"], st["length_check"], st["null_check"],
        st["bounds_check"], st["clamp"], st["cast"],
        st["sizeof_guard"], st["early_return_guard"], st["loop_bound"],
        st["guards"] / (len(unsan) + 1),
        len(a["guarded"]) / (len(a["tainted"]) + 1),
        len(a["freed"]),
        sum(1 for e in unsan if e["hops"] == 0),
        sum(1 for e in unsan if e["hops"] >= 2),
        sum(1 for e in san if e["hops"] >= 2),
        len({e["variable"] for e in unsan}),
        len({e["sink"] for e in unsan}),
        len({e["category"] for e in unsan}),
    ]                                            # +41 = 57
    feats += [1.0 if any(e["sink"] == s for e in unsan) else 0.0
              for s in _SINK_NAMES]              # +12 = 69
    feats += [
        1.0 if any(e["category"] == "exec" for e in unsan) else 0.0,
        1.0 if any(e["category"] == "copy" for e in unsan) else 0.0,
        st["propagate"] / (len(a["params"]) + 1),
    ]                                            # +3 = 72
    # Finer continuous features: coarse counts tie on ~half of pairs
    # (fix invisible to taint), densities/severity break some ties.
    ns = max(a["statements"], 1)
    sev = {"exec": 3.0, "copy": 2.0, "format": 2.0, "mem": 1.5,
           "alloc": 1.0, "index_deref": 1.0, "free": 1.5, "ret": 0.5}
    feats += [
        len(unsan) / ns, len(san) / ns, len(ev) / ns,
        st["guards"] / ns, st["propagate"] / ns,
        len(a["tainted"]) / ns,
        sum(sev[e["category"]] for e in unsan),
        sum(e["hops"] for e in unsan) / (len(unsan) + 1),
        sum(e["hops"] for e in san) / (len(san) + 1),
        len({e["variable"] for e in unsan}) / (len(a["params"]) + 1),
        len(unsan) / (len(a["tainted"]) + 1),
        len(san) / (len(a["guarded"]) + 1),
    ]                                            # +12 = 84
    return [float(x) for x in feats]


def _read_jsonl(path: Path):
    if not path.exists():
        raise FileNotFoundError(
            f"{path} missing -- download PrimeVul splits first "
            f"(see REAL_DATA_TRAINING.md); training itself is offline")
    return [json.loads(l) for l in
            path.read_text(errors="replace").splitlines() if l.strip()]


class TaintModel:
    """Stdlib inference: taint channel + Step 4 ensemble + flows."""

    def __init__(self, payload: dict):
        self.meta = {k: v for k, v in payload.items()
                     if k not in ("weights", "mu", "sd")}
        self.w, self.mu, self.sd = (payload["weights"], payload["mu"],
                                    payload["sd"])
        self.bias = float(payload.get("bias", 0.0))
        self.ens = payload.get("ensemble", {})

    @classmethod
    def load(cls, path=None):
        p = Path(path) if path else ROOT / "models" / MODEL_FILE
        return cls(json.loads(p.read_text()))

    def logit(self, code: str) -> float:
        x = taint_features(code)
        return sum(wi * max(-5.0, min(5.0, (xi - mi) / (si or 1e-9)))
                   for wi, xi, mi, si in zip(self.w, x, self.mu, self.sd)
                   ) + self.bias

    def predict(self, code: str) -> dict:
        logit = self.logit(code)
        prob = 1.0 / (1.0 + math.exp(-max(min(logit, 30), -30)))
        flows = taint_analysis(code)["events"]
        return {"probability_vulnerable": round(prob, 4),
                "logit": round(logit, 4), "model": "patchguard-taint",
                "parameters": self.meta.get("parameters"),
                "taint_flows": flows,
                "unsanitised_flows": sum(1 for f in flows
                                         if not f["sanitised"]),
                "note": "prioritisation signal only; rule engine decides"}

    def predict_ensemble(self, code: str) -> dict:
        from .structfeat import StructModel
        from .tokenfeat import TokenModel
        e = self.ens
        parts = {"token": TokenModel.load().logit(code),
                 "struct": StructModel.load().logit(code),
                 "taint": self.logit(code)}
        z = sum(e[f"w_{k}"] * (v - e[f"{k}_mean"]) / e[f"{k}_std"]
                for k, v in parts.items())
        cal = e["platt_a"] * z + e["platt_b"]
        prob = 1.0 / (1.0 + math.exp(-max(min(cal, 30), -30)))
        abstain = e["abstain_low"] < prob < e["abstain_high"]
        flows = taint_analysis(code)["events"]
        return {"probability_vulnerable": round(prob, 4),
                "ensemble_score": round(z, 4),
                "token_logit": round(parts["token"], 4),
                "struct_logit": round(parts["struct"], 4),
                "taint_logit": round(parts["taint"], 4),
                "abstain": abstain,
                "verdict": ("abstain -- rule engine/human decides"
                            if abstain else
                            "flag" if prob >= 0.5 else "clear"),
                "model": "patchguard-ensemble-step4",
                "taint_flows": flows,
                "unsanitised_flows": sum(1 for f in flows
                                         if not f["sanitised"]),
                "note": "prioritisation signal only; rule engine decides"}


def predict_taint(code: str, path=None) -> dict:
    return TaintModel.load(path).predict_ensemble(code)


def train_taint(epochs=60, lr=0.05, l2=1e-3, pair_w=1.0, seeds=5,
                log=print) -> dict:
    """Train taint channel (numpy) + validation-selected 3-way blend."""
    import numpy as np
    from .structfeat import StructModel, structural_features
    from .tokenfeat import TokenModel, _metrics
    t0 = time.time()
    data = {}
    for s in ("train", "valid", "test"):
        rows = _read_jsonl(PAIRED_DIR / f"primevul_{s}_paired.jsonl")
        data[s] = {
            "rows": rows,
            "X": np.array([taint_features(r["func"]) for r in rows]),
            "y": np.array([r["target"] for r in rows]),
            "lens": np.array([len(r["func"].split()) for r in rows]),
        }
        log(f"{s}: {len(rows)} rows, taint features done")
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
    tm, sm = TokenModel.load(), StructModel.load()
    chan = {}
    for s in data:
        chan[s] = {
            "taint": Z(data[s]["X"]) @ w + b,
            "token": np.array([tm.logit(r["func"])
                               for r in data[s]["rows"]]),
            "struct": np.array([
                sum(wi * max(-5.0, min(5.0, (xi - mi) / (si or 1e-9)))
                    for wi, xi, mi, si in zip(
                        sm.w, structural_features(r["func"]),
                        sm.mu, sm.sd)) + sm.bias
                for r in data[s]["rows"]]),
        }
    vy, vl = data["valid"]["y"], data["valid"]["lens"]
    stats = {k: (float(chan["valid"][k].mean()),
                 float(chan["valid"][k].std())) for k in chan["valid"]}

    def blend(split, weights):
        return sum(weights[k] * (chan[split][k] - stats[k][0])
                   / stats[k][1] for k in weights)

    # 3-way simplex grid, selected on validation only.
    best = None
    for wt in np.linspace(0, 1, 11):
        for ws_ in np.linspace(0, 1 - wt, 11):
            weights = {"token": float(wt), "struct": float(ws_),
                       "taint": float(1 - wt - ws_)}
            m = _metrics(vy, blend("valid", weights), lens=vl)
            score = m["auc"] + m.get("pair_accuracy", 0)
            if best is None or score > best[0]:
                best = (score, weights, m)
    weights = best[1]
    # Step 3 ensemble reconstructed for an honest before/after.
    e3 = sm.ens
    step3 = {s: (e3["alpha_token"]
                 * (chan[s]["token"] - e3["token_mean"]) / e3["token_std"]
                 + (1 - e3["alpha_token"])
                 * (chan[s]["struct"] - e3["struct_mean"])
                 / e3["struct_std"]) for s in data}
    # Platt calibration + abstention band on validation.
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
        "taint_valid": _metrics(vy, chan["valid"]["taint"], lens=vl),
        "taint_test": _metrics(data["test"]["y"], chan["test"]["taint"],
                               lens=data["test"]["lens"]),
        "step3_valid": _metrics(vy, step3["valid"], lens=vl),
        "step3_test": _metrics(data["test"]["y"], step3["test"],
                               lens=data["test"]["lens"]),
        "ensemble_valid": best[2],
        "ensemble_test": _metrics(data["test"]["y"],
                                  blend("test", weights),
                                  lens=data["test"]["lens"]),
        "selective_valid": selective("valid"),
        "selective_test": selective("test"),
    }
    try:
        vrows = _read_jsonl(FULL_DIR / "primevul_valid.jsonl")
        vpos = [r for r in vrows if r["target"] == 1]
        vneg = [r for r in vrows if r["target"] == 0]
        rng = np.random.default_rng(7)
        sel = vpos + [vneg[i] for i in
                      rng.choice(len(vneg), 6000, replace=False)]
        xs = np.array([taint_features(r["func"]) for r in sel])
        sub = {"taint": Z(xs) @ w + b,
               "token": np.array([tm.logit(r["func"]) for r in sel]),
               "struct": np.array([sm.logit(r["func"]) for r in sel])}
        zz = sum(weights[k] * (sub[k] - stats[k][0]) / stats[k][1]
                 for k in weights)
        uy = np.array([r["target"] for r in sel])
        metrics["ensemble_unpaired_valid_subsample"] = _metrics(uy, zz)
        metrics["ensemble_unpaired_valid_subsample"]["rows"] = int(len(sel))
        metrics["taint_unpaired_valid_subsample"] = _metrics(
            uy, sub["taint"])
    except Exception as exc:
        log(f"unpaired check skipped: {exc}")
    payload = {
        "model": "patchguard-taint", "version": 1,
        "parameters": int(len(w) + 1),
        "features": "84 intra-procedural data-flow/taint features "
                    "(sources, propagation hops, guards/sanitisers on "
                    "the tainted variable, unsanitised vs sanitised "
                    "sink flows by category); no length feature",
        "recipe": {"epochs": epochs, "lr": lr, "l2": l2,
                   "pair_weight": pair_w, "seeds_averaged": seeds,
                   "loss": "pairwise ranking + BCE, paired PrimeVul train",
                   "selection": "3-way blend/calibration/abstention on "
                                "paired validation only",
                   "training": "numpy CPU; inference stdlib"},
        "datasets": {s: {"rows": int(len(data[s]["y"])),
                         "vulnerable": int(data[s]["y"].sum())}
                     for s in data},
        "bias": b,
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
    log(f"saved {out} ({out.stat().st_size} bytes) weights {weights} "
        f"metrics {metrics}")
    return {"status": "ok", "model_file": str(out),
            "parameters": int(len(w) + 1), "metrics": metrics,
            "ensemble": payload["ensemble"]}
