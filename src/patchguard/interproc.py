"""PatchGuard Step 5: inter-procedural analysis channel.

Step 4 taint stops at the function boundary, yet about half of paired
fixes are invisible intra-procedurally (caller-side check, wrapper
change). This module crosses that boundary two ways:

* defined functions in the input get summaries computed from the
  Step 4 taint engine (parameter -> unsanitised/sanitised sink,
  parameter guarded, parameter freed, tainted return), iterated so
  summaries propagate through call chains (A calls B calls sink);
  call sites passing tainted arguments into a summarised callee are
  recorded as explainable inter-procedural flows;
* unknown callees (the common PrimeVul case: one function, callees
  not shown) are classified by name semantics -- check/validate,
  copy, alloc, free, exec, format, input, lock -- and the call site
  is analysed: tainted argument position, out-parameter, return
  value assigned / checked / ignored, error-code test, callback
  registration, function-pointer call, recursion.

Features (no length feature) train a small pairwise channel like
Steps 3-4; a token+structural+taint+inter blend, Platt calibration
and abstention band are selected on paired validation only. Honest
scope: name-based, summary-based, no pointer aliasing across calls;
a prioritisation signal and an explainable flow report, never a
verdict. The deterministic rule engine still decides.
"""
from __future__ import annotations

import json
import math
import re
import time
from pathlib import Path

from .taintfeat import _clean, _params, _vars_in, taint_analysis

ROOT = Path(__file__).resolve().parents[2]
PAIRED_DIR = ROOT / "data" / "real" / "primevul"
FULL_DIR = ROOT / "data" / "real" / "primevul_full"
MODEL_FILE = "patchguard_inter.json"

_CONTROL = {"if", "for", "while", "switch", "return", "sizeof",
            "catch", "else", "do"}
_KNOWN = {
    "printf", "fprintf", "sprintf", "snprintf", "vsprintf", "puts",
    "malloc", "calloc", "realloc", "free", "alloca", "memcpy",
    "memmove", "memset", "memcmp", "strcpy", "strncpy", "strcat",
    "strncat", "strlen", "strnlen", "strcmp", "strncmp", "strchr",
    "strstr", "strdup", "system", "popen", "exit", "abort", "assert",
    "read", "write", "open", "close", "recv", "send", "fgets",
    "fread", "fwrite", "fopen", "fclose", "scanf", "sscanf",
    "getenv", "atoi", "atol", "abs", "min", "max", "clamp",
}
_CLASS_PATTERNS = [
    ("check", r"check|validate|sanitize|sanitise|verify|is_valid|"
              r"range|bound|escape|encode|filter|auth"),
    ("copy", r"strcpy|strcat|memcpy|memmove|copy|dup|clone"),
    ("alloc", r"malloc|calloc|realloc|alloc|new_|create|init|open"),
    ("free", r"free|destroy|release|cleanup|close|delete|put_|unref"),
    ("exec", r"system|popen|exec|spawn|run_|shell|command"),
    ("format", r"printf|format|log|print|snprintf|sprintf"),
    ("input", r"read|recv|input|get_|fetch|parse|decode|load|scan"),
    ("lock", r"lock|mutex|spin|sem_|acquire"),
]


def _classify(name: str) -> str:
    low = name.lower()
    for cls, pat in _CLASS_PATTERNS:
        if re.search(pat, low):
            return cls
    return "unknown"


def _functions(code: str):
    """[(name, params, text)] for function definitions in cleaned code."""
    out = []
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(([^;{}()]*)\)\s*\{", code):
        name = m.group(1)
        if name in _CONTROL:
            continue
        start = m.end() - 1
        depth, i = 0, start
        while i < len(code):
            if code[i] == "{":
                depth += 1
            elif code[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        text = code[m.start():i + 1]
        out.append((name, _params(text), text, m.start()))
    return out


def _split_args(argstr: str):
    args, depth, cur = [], 0, ""
    for ch in argstr:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            args.append(cur.strip()); cur = ""
        else:
            cur += ch
    if cur.strip():
        args.append(cur.strip())
    return args


def _calls(code: str):
    """[(name, args, pos, line)] call sites (simple balanced scan)."""
    out = []
    newlines = [i for i, ch in enumerate(code) if ch == "\n"]
    import bisect
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", code):
        name = m.group(1)
        if name in _CONTROL:
            continue
        i, depth = m.end(), 1
        while i < len(code) and depth:
            if code[i] == "(":
                depth += 1
            elif code[i] == ")":
                depth -= 1
            i += 1
        out.append((name, _split_args(code[m.end():i - 1]), m.start(),
                    bisect.bisect_left(newlines, m.start()) + 1))
    return out


_BASE_CACHE = {}


def _summary(name, params, text, summaries):
    """Parameter -> sink/guard/free/return summary for one function."""
    key = hash(text)
    a = _BASE_CACHE.get(key)
    if a is None:
        if len(_BASE_CACHE) > 64:
            _BASE_CACHE.clear()
        a = taint_analysis(text)
        _BASE_CACHE[key] = a
    pnames = [p for p, _ in params]
    unsan, san, freed, guarded = set(), set(), set(), set()
    for e in a["events"]:
        if e["variable"] in pnames:
            (san if e["sanitised"] else unsan).add(e["variable"])
            if e["category"] == "free":
                freed.add(e["variable"])
    guarded = {p for p in pnames if p in a["guarded"]}
    ret_tainted = any(e["category"] == "ret" for e in a["events"])
    # Propagate through callees: tainted arg into a summarised callee
    # whose corresponding parameter reaches an unsanitised sink makes
    # this function's parameter reach that sink too.
    tainted = set(a["tainted"])
    for callee, args, _pos, _ln in _calls(text):
        if callee == name or callee not in summaries:
            continue
        cs = summaries[callee]
        for idx, arg in enumerate(args):
            if idx >= len(cs["params"]):
                break
            arg_vars = [v for v in _vars_in(arg) if v in pnames]
            cparam = cs["params"][idx]
            for v in arg_vars:
                if cparam in cs["unsan_sink"]:
                    unsan.add(v)
                if cparam in cs["guarded"]:
                    guarded.add(v)
                if cparam in cs["freed"]:
                    freed.add(v)
        if cs["ret_tainted"]:
            ret_tainted = True
    return {"params": pnames, "unsan_sink": unsan, "san_sink": san,
            "guarded": guarded, "freed": freed,
            "ret_tainted": ret_tainted}


def inter_analysis(code: str) -> dict:
    """Call graph + summaries + inter-procedural flows (explainable)."""
    c = _clean(code)
    funcs = _functions(c)
    summaries = {}
    # Iterate summaries to a fixpoint (call chains, mutual recursion);
    # base taint per function is cached inside _summary.
    rounds = 3 if len(funcs) > 1 else 1
    for _ in range(rounds):
        for name, params, text, _start in funcs:
            summaries[name] = _summary(name, params, text, summaries)
    if len(funcs) == 1 and hash(funcs[0][2]) in _BASE_CACHE:
        a = _BASE_CACHE[hash(funcs[0][2])]
    else:
        a = taint_analysis(code)
    tainted, guarded = set(a["tainted"]), set(a["guarded"])
    defined = {n for n, _, _, _ in funcs}
    def_starts = {start for _n, _p, _t, start in funcs}
    for _n, params, _t, _s in funcs:
        tainted.update(p for p, _ptr in params)
    calls = [cl for cl in _calls(c) if cl[2] not in def_starts]
    flows, stats = [], {
        "calls": 0, "unknown_calls": 0, "defined_calls": 0,
        "tainted_arg_calls": 0, "tainted_arg_unknown": 0,
        "tainted_arg_check": 0, "tainted_arg_copy": 0,
        "tainted_arg_alloc": 0, "tainted_arg_free": 0,
        "tainted_arg_exec": 0, "tainted_arg_format": 0,
        "tainted_arg_input": 0, "tainted_arg_lock": 0,
        "out_param": 0, "ret_assigned": 0, "ret_checked": 0,
        "ret_ignored": 0, "ret_ignored_check": 0, "ret_ignored_alloc": 0,
        "check_in_condition": 0, "callback": 0, "fn_pointer_call": 0,
        "recursion": 0, "summary_unsan_flow": 0,
        "summary_san_flow": 0, "summary_guard_flow": 0,
        "summary_free_flow": 0, "summary_ret_tainted": 0,
        "double_free_risk": 0, "use_after_callee_free": 0,
        "max_args": 0, "tainted_first_arg": 0, "tainted_last_arg": 0,
        "multi_tainted_args": 0, "guarded_arg": 0,
    }
    freed_by_callee = set()
    recursive = {fn for fn, _p, text, _s in funcs
                 if re.search(r"\b" + re.escape(fn) + r"\s*\(",
                              text.split("{", 1)[-1])}
    for name, args, pos, ln in calls:
        stats["calls"] += 1
        stats["max_args"] = max(stats["max_args"], len(args))
        cls = _classify(name)
        is_defined = name in defined
        if is_defined:
            stats["defined_calls"] += 1
        elif name not in _KNOWN:
            stats["unknown_calls"] += 1
        arg_vars = [_vars_in(arg) for arg in args]
        taint_idx = [i for i, vs in enumerate(arg_vars)
                     if any(v in tainted for v in vs)]
        if taint_idx:
            stats["tainted_arg_calls"] += 1
            if not is_defined and name not in _KNOWN:
                stats["tainted_arg_unknown"] += 1
            key = f"tainted_arg_{cls}"
            if key in stats:
                stats[key] += 1
            if 0 in taint_idx:
                stats["tainted_first_arg"] += 1
            if len(args) - 1 in taint_idx and len(args) > 1:
                stats["tainted_last_arg"] += 1
            if len(taint_idx) > 1:
                stats["multi_tainted_args"] += 1
            if any(v in guarded for i in taint_idx for v in arg_vars[i]):
                stats["guarded_arg"] += 1
        if any(arg.strip().startswith("&") for arg in args):
            stats["out_param"] += 1
        # Return-value handling: look at the enclosing statement.
        stmt_start = max(c.rfind(";", 0, pos), c.rfind("{", 0, pos),
                         c.rfind("}", 0, pos)) + 1
        before = c[stmt_start:pos]
        after = c[pos:pos + 300]
        assigned = re.search(r"([A-Za-z_]\w*)\s*=[^=]*$", before)
        in_cond = bool(re.search(r"\b(?:if|while)\s*\([^)]*$", before))
        if in_cond:
            stats["check_in_condition"] += 1
            stats["ret_checked"] += 1
        elif assigned:
            stats["ret_assigned"] += 1
            var = assigned.group(1)
            if re.search(r"\bif\s*\(\s*!?\s*" + re.escape(var) + r"\b|"
                         r"\b" + re.escape(var) + r"\s*(?:==|!=|<|>)",
                         after):
                stats["ret_checked"] += 1
        elif re.fullmatch(r"\s*(?:return\s*)?", before):
            if "return" not in before:
                stats["ret_ignored"] += 1
                if cls == "check":
                    stats["ret_ignored_check"] += 1
                if cls == "alloc":
                    stats["ret_ignored_alloc"] += 1
        if re.search(r"\(\s*\*\s*\w+\s*\)\s*\(", c[max(0, pos - 30):pos + len(name) + 1]):
            stats["fn_pointer_call"] += 1
        if name in recursive:
            stats["recursion"] += 1
        # Summary-based flows into defined callees.
        if is_defined and name in summaries:
            cs = summaries[name]
            for idx in taint_idx:
                if idx >= len(cs["params"]):
                    break
                cparam = cs["params"][idx]
                var = next(v for v in arg_vars[idx] if v in tainted)
                kind = None
                if cparam in cs["unsan_sink"]:
                    kind = "unsanitised_sink_in_callee"
                    stats["summary_unsan_flow"] += 1
                elif cparam in cs["guarded"]:
                    kind = "guarded_in_callee"
                    stats["summary_guard_flow"] += 1
                elif cparam in cs["san_sink"]:
                    kind = "sanitised_sink_in_callee"
                    stats["summary_san_flow"] += 1
                if cparam in cs["freed"]:
                    stats["summary_free_flow"] += 1
                    if var in freed_by_callee:
                        stats["double_free_risk"] += 1
                    freed_by_callee.add(var)
                    kind = kind or "freed_in_callee"
                if kind:
                    flows.append({"line": ln, "callee": name,
                                  "variable": var, "arg_index": idx,
                                  "kind": kind,
                                  "sanitised": kind !=
                                  "unsanitised_sink_in_callee"})
            if cs["ret_tainted"] and assigned:
                stats["summary_ret_tainted"] += 1
                flows.append({"line": ln, "callee": name,
                              "variable": assigned.group(1),
                              "arg_index": None,
                              "kind": "tainted_return_from_callee",
                              "sanitised": False})
        if any(v in freed_by_callee for vs in arg_vars for v in vs) \
                and cls != "free":
            stats["use_after_callee_free"] += 1
    # Callback registration: defined function passed as argument.
    for name, args, _pos, _ln in calls:
        for arg in args:
            if arg.strip() in defined:
                stats["callback"] += 1
    edges = {(fn, callee) for fn, _p, text, _s in funcs
             for callee, _a, _pos, _ln in _calls(text)
             if callee in defined}
    return {"functions": [n for n, _, _, _ in funcs],
            "summaries": {k: {kk: (sorted(vv) if isinstance(vv, set)
                                   else vv)
                              for kk, vv in v.items()}
                          for k, v in summaries.items()},
            "call_graph_edges": sorted(edges), "flows": flows,
            "stats": stats, "statements": a["statements"]}


_STAT_KEYS = [
    "calls", "unknown_calls", "defined_calls", "tainted_arg_calls",
    "tainted_arg_unknown", "tainted_arg_check", "tainted_arg_copy",
    "tainted_arg_alloc", "tainted_arg_free", "tainted_arg_exec",
    "tainted_arg_format", "tainted_arg_input", "tainted_arg_lock",
    "out_param", "ret_assigned", "ret_checked", "ret_ignored",
    "ret_ignored_check", "ret_ignored_alloc", "check_in_condition",
    "callback", "fn_pointer_call", "recursion", "summary_unsan_flow",
    "summary_san_flow", "summary_guard_flow", "summary_free_flow",
    "summary_ret_tainted", "double_free_risk", "use_after_callee_free",
    "max_args", "tainted_first_arg", "tainted_last_arg",
    "multi_tainted_args", "guarded_arg",
]


def inter_features(code: str) -> list[float]:
    """Inter-procedural features; no raw length feature."""
    a = inter_analysis(code)
    st, ns = a["stats"], max(a["statements"], 1)
    feats = [float(st[k]) for k in _STAT_KEYS]           # 33
    n_calls = max(st["calls"], 1)
    feats += [
        len(a["functions"]), len(a["call_graph_edges"]),
        st["unknown_calls"] / n_calls,
        st["tainted_arg_calls"] / n_calls,
        st["ret_checked"] / max(st["ret_assigned"] + st["check_in_condition"], 1),
        st["ret_ignored"] / n_calls,
        st["guarded_arg"] / max(st["tainted_arg_calls"], 1),
        st["tainted_arg_check"] / max(st["tainted_arg_calls"], 1),
        (st["tainted_arg_copy"] + st["tainted_arg_exec"]
         + st["tainted_arg_format"]) / max(st["tainted_arg_calls"], 1),
        st["summary_unsan_flow"] / ns, st["calls"] / ns,
        st["unknown_calls"] / ns, st["tainted_arg_calls"] / ns,
        1.0 if st["summary_unsan_flow"] else 0.0,
        1.0 if st["ret_ignored_check"] else 0.0,
        1.0 if st["double_free_risk"] else 0.0,
        1.0 if st["use_after_callee_free"] else 0.0,
        1.0 if len(a["functions"]) > 1 else 0.0,
    ]                                                    # +18 = 51
    return feats


def _read_jsonl(path: Path):
    if not path.exists():
        raise FileNotFoundError(
            f"{path} missing -- download PrimeVul splits first "
            f"(see REAL_DATA_TRAINING.md); training itself is offline")
    return [json.loads(l) for l in
            path.read_text(errors="replace").splitlines() if l.strip()]


class InterModel:
    """Stdlib inference: inter channel + Step 5 ensemble + flows."""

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
        x = inter_features(code)
        return sum(wi * max(-5.0, min(5.0, (xi - mi) / (si or 1e-9)))
                   for wi, xi, mi, si in zip(self.w, x, self.mu, self.sd)
                   ) + self.bias

    def predict_ensemble(self, code: str) -> dict:
        from .structfeat import StructModel
        from .taintfeat import TaintModel
        from .tokenfeat import TokenModel
        e = self.ens
        parts = {"token": TokenModel.load().logit(code),
                 "struct": StructModel.load().logit(code),
                 "taint": TaintModel.load().logit(code),
                 "inter": self.logit(code)}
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
                "model": "patchguard-ensemble-step5",
                "functions": ia["functions"],
                "interprocedural_flows": ia["flows"],
                "unsanitised_flows": sum(1 for f in ia["flows"]
                                         if not f["sanitised"]),
                "note": "prioritisation signal only; rule engine decides"}


def predict_inter(code: str, path=None) -> dict:
    return InterModel.load(path).predict_ensemble(code)


def train_inter(epochs=60, lr=0.05, l2=1e-3, pair_w=1.0, seeds=5,
                log=print) -> dict:
    """Train inter channel (numpy) + validation-selected 4-way blend."""
    import numpy as np
    from .structfeat import StructModel
    from .taintfeat import TaintModel
    from .tokenfeat import TokenModel, _metrics
    t0 = time.time()
    data = {}
    for s in ("train", "valid", "test"):
        rows = _read_jsonl(PAIRED_DIR / f"primevul_{s}_paired.jsonl")
        data[s] = {
            "rows": rows,
            "X": np.array([inter_features(r["func"]) for r in rows]),
            "y": np.array([r["target"] for r in rows]),
            "lens": np.array([len(r["func"].split()) for r in rows]),
        }
        log(f"{s}: {len(rows)} rows, inter features done")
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
    tm, sm, qm = TokenModel.load(), StructModel.load(), TaintModel.load()
    chan = {}
    for s in data:
        chan[s] = {
            "inter": Z(data[s]["X"]) @ w + b,
            "token": np.array([tm.logit(r["func"])
                               for r in data[s]["rows"]]),
            "struct": np.array([sm.logit(r["func"])
                                for r in data[s]["rows"]]),
            "taint": np.array([qm.logit(r["func"])
                               for r in data[s]["rows"]]),
        }
    vy, vl = data["valid"]["y"], data["valid"]["lens"]
    stats = {k: (float(chan["valid"][k].mean()),
                 float(chan["valid"][k].std())) for k in chan["valid"]}

    def blend(split, weights):
        return sum(weights[k] * (chan[split][k] - stats[k][0])
                   / stats[k][1] for k in weights)

    # 4-way simplex grid (step 0.1), selected on validation only.
    best = None
    grid = [i / 10 for i in range(11)]
    for wt in grid:
        for ws_ in grid:
            for wq in grid:
                wi = 1 - wt - ws_ - wq
                if wi < -1e-9:
                    continue
                weights = {"token": wt, "struct": ws_, "taint": wq,
                           "inter": round(wi, 10)}
                m = _metrics(vy, blend("valid", weights), lens=vl)
                score = m["auc"] + m.get("pair_accuracy", 0)
                if best is None or score > best[0]:
                    best = (score, weights, m)
    weights = best[1]
    # Step 4 ensemble reconstructed for an honest before/after.
    e4 = qm.ens
    step4 = {s: sum(e4[f"w_{k}"] * (chan[s][k] - e4[f"{k}_mean"])
                    / e4[f"{k}_std"]
                    for k in ("token", "struct", "taint"))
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
        "inter_valid": _metrics(vy, chan["valid"]["inter"], lens=vl),
        "inter_test": _metrics(data["test"]["y"], chan["test"]["inter"],
                               lens=data["test"]["lens"]),
        "step4_valid": _metrics(vy, step4["valid"], lens=vl),
        "step4_test": _metrics(data["test"]["y"], step4["test"],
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
        xs = np.array([inter_features(r["func"]) for r in sel])
        sub = {"inter": Z(xs) @ w + b,
               "token": np.array([tm.logit(r["func"]) for r in sel]),
               "struct": np.array([sm.logit(r["func"]) for r in sel]),
               "taint": np.array([qm.logit(r["func"]) for r in sel])}
        zz = sum(weights[k] * (sub[k] - stats[k][0]) / stats[k][1]
                 for k in weights)
        uy = np.array([r["target"] for r in sel])
        metrics["ensemble_unpaired_valid_subsample"] = _metrics(uy, zz)
        metrics["ensemble_unpaired_valid_subsample"]["rows"] = int(len(sel))
        metrics["inter_unpaired_valid_subsample"] = _metrics(
            uy, sub["inter"])
    except Exception as exc:
        log(f"unpaired check skipped: {exc}")
    payload = {
        "model": "patchguard-inter", "version": 1,
        "parameters": int(len(w) + 1),
        "features": f"{len(w)} inter-procedural features (call graph, "
                    "callee summaries param->sink/guard/free/return "
                    "propagated through chains, unknown-callee name "
                    "semantics, tainted argument positions, return "
                    "checked/ignored, callback/fn-pointer/recursion); "
                    "no length feature",
        "recipe": {"epochs": epochs, "lr": lr, "l2": l2,
                   "pair_weight": pair_w, "seeds_averaged": seeds,
                   "loss": "pairwise ranking + BCE, paired PrimeVul train",
                   "selection": "4-way blend/calibration/abstention on "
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
