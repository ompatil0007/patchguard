"""PatchGuard trainable multi-model ML layer — pure stdlib, offline.

Multiple models implemented from scratch (no numpy/sklearn):
  * Logistic regression (gradient descent, standardised features)
  * Gaussian naive Bayes
  * Decision tree (CART, Gini impurity)
  * Random-forest-lite (bootstrap + feature subsampling over CART trees)
  * MLP neural net (one tanh hidden layer, backprop)
  * Isolation-forest-lite anomaly detector (trained on safe lines only)

They train on a synthetic, labelled code-line dataset generated in code
below (vulnerable vs safe variants of the same idioms), with a
deterministic seed and a train/validation/test split.  Ensemble weights
come from validation F1; reported metrics are on the held-out test split.
Weights save/load as JSON under ``workspace/patchguard/models/``.

Honesty note: the dataset is synthetic and template-generated, so test
metrics measure fit to these idiom families, not real-world accuracy.
"""
from __future__ import annotations

import json
import math
import random
import re
from pathlib import Path

SEED = 42
DEFAULT_MODEL_DIR = Path(__file__).resolve().parents[2] / "models"
MODEL_FILE = "patchguard_ml.json"

# ---------------------------------------------------------------- features
FEATURE_NAMES = [
    "len_norm", "entropy_norm", "digit_ratio", "upper_ratio",
    "quote_norm", "paren_norm", "has_eval_exec", "has_shell_exec",
    "has_unsafe_deserialize", "has_weak_hash", "has_insecure_flag",
    "has_sql_execute", "has_secret_literal", "has_dom_sink",
    "has_user_input", "has_safe_api", "has_string_building",
    "has_insecure_random", "has_permissive_fs", "has_plain_http",
    "risk_keyword_count", "longest_literal_norm", "has_auth_bypass",
    "special_ratio", "has_network_call", "has_file_io",
]

_RISK_WORDS = ("eval", "exec", "pickle", "md5", "sha1", "shell", "password",
               "secret", "token", "innerhtml", "os.system", "verify=false",
               "debug=true", "chmod", "777", "yaml.load", "marshal",
               "deserial", "admin", "bypass")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def extract_features(line: str) -> list[float]:
    """Hand-crafted numeric features for one code line. Deterministic."""
    s = line.strip()
    low = s.lower()
    n = max(len(s), 1)
    literals = re.findall(r"""['"]([^'"]*)['"]""", s)
    longest = max((len(x) for x in literals), default=0)
    sql = bool(re.search(r"\b(select|insert|update|delete|drop)\b", low))
    execute = bool(re.search(r"\.(execute|executemany|query|raw)\s*\(", low))
    secret_name = bool(re.search(
        r"\b(api[_-]?key|password|passwd|secret|token|private[_-]?key)\b", low))
    secret_literal = secret_name and bool(
        re.search(r"""=\s*['"][^'"]{3,}['"]""", s)) and "environ" not in low
    safe_api = bool(re.search(
        r"(literal_eval|safe_load|sha256|sha512|secrets\.|textcontent|"
        r"shell\s*=\s*false|verify\s*=\s*true|environ|getenv|"
        r"parameteriz|placeholder|bcrypt|argon2|pbkdf2|compare_digest|"
        r"escape\(|sanitize|bleach\.|shlex\.quote)", low)) or (
        execute and ("%s" in s or "?" in s))
    feats = [
        min(len(s) / 120.0, 2.0),
        _entropy(s) / 5.0,
        sum(c.isdigit() for c in s) / n,
        sum(c.isupper() for c in s) / n,
        min(s.count("'") + s.count('"'), 8) / 4.0,
        min(s.count("("), 6) / 3.0,
        1.0 if re.search(r"(?<![\w.])eval\s*\(|(?<![\w.])exec\s*\(|"
                         r"__import__\s*\(|compile\s*\([^)]*['\"]exec", low) else 0.0,
        1.0 if re.search(r"os\.system\s*\(|os\.popen\s*\(|shell\s*=\s*true|"
                         r"commands\.|subprocess\.[a-z]+\([^)]*\+", low) else 0.0,
        1.0 if re.search(r"pickle\.loads?\s*\(|marshal\.loads?\s*\(|"
                         r"yaml\.load\s*\((?![^)]*safe)|shelve\.|"
                         r"dill\.loads?\s*\(", low) else 0.0,
        1.0 if re.search(r"\b(md5|sha1)\s*\(", low) else 0.0,
        1.0 if re.search(r"verify\s*=\s*false|debug\s*=\s*true|"
                         r"allow[_-]?all|ssl.*false|check_hostname\s*=\s*false",
                         low) else 0.0,
        1.0 if (sql and execute) else 0.0,
        1.0 if secret_literal else 0.0,
        1.0 if re.search(r"innerhtml\s*=|document\.write\s*\(|"
                          r"dangerouslysetinnerhtml|outerhtml\s*=", low) else 0.0,
        1.0 if re.search(r"request\.|input\s*\(|sys\.argv|user[_-]?input|"
                          r"req\.(body|query|params)|form\[|args\.get", low) else 0.0,
        1.0 if safe_api else 0.0,
        1.0 if re.search(r"""f['"]|\.format\s*\(|['"]\s*\+|\+\s*['"]|%\s*\(""",
                         s) else 0.0,
        1.0 if re.search(r"\brandom\.(random|randint|choice|getrandbits)\s*\(",
                         low) and "secrets" not in low else 0.0,
        1.0 if re.search(r"chmod\s*\([^)]*0o?777|0o777|world[_-]?writable|"
                         r"makedirs\([^)]*mode\s*=\s*0o777", low) else 0.0,
        1.0 if "http://" in low and "localhost" not in low else 0.0,
        min(sum(low.count(w) for w in _RISK_WORDS), 5) / 2.0,
        min(longest / 40.0, 2.0),
        1.0 if re.search(r"is[_-]?admin\s*=\s*true|auth\w*\s*=\s*false|"
                          r"skip[_-]?auth|login_required\s*=\s*false|"
                          r"permission_classes\s*=\s*\[\s*allowany", low) else 0.0,
        sum(not c.isalnum() and not c.isspace() for c in s) / n,
        1.0 if re.search(r"requests\.(get|post|put|delete)\s*\(|urlopen\s*\(|"
                          r"fetch\s*\(|axios\.", low) else 0.0,
        1.0 if re.search(r"\bopen\s*\(|read_file|write_file|\.read\s*\(|"
                          r"os\.path\.join", low) else 0.0,
    ]
    assert len(feats) == len(FEATURE_NAMES)
    return feats


# ------------------------------------------------------- synthetic dataset
_VARS = ["data", "payload", "value", "user_input", "name", "blob", "text",
         "item", "record", "msg", "content", "raw", "entry", "field"]
_SECRETS = ["sk-live-9f2ka81mz", "AKIAIOSFODNN7EXAMPLE", "hunter2secret",
            "p@ssw0rd-2026-x", "tok_8f7d6c5b4a", "supersecretkey123"]


def _vuln_templates(rng: random.Random) -> list[str]:
    v, w = rng.choice(_VARS), rng.choice(_VARS)
    sec = rng.choice(_SECRETS)
    return [
        f"result = eval({v})",
        f"exec({v})",
        f"os.system('ls ' + {v})",
        f"subprocess.run(cmd, shell=True)",
        f"subprocess.Popen({v}, shell=True)",
        f"obj = pickle.loads({v})",
        f"obj = pickle.load(open('cache.pkl','rb'))",
        f"cfg = yaml.load({v})",
        f"h = hashlib.md5({v}.encode()).hexdigest()",
        f"digest = hashlib.sha1({w}.encode()).hexdigest()",
        f"r = requests.get(url, verify=False)",
        f"app.run(debug=True, host='0.0.0.0')",
        f"cur.execute(f\"SELECT * FROM users WHERE id={{{v}}}\")",
        f"cur.execute(\"DELETE FROM t WHERE name='\" + {v} + \"'\")",
        f"db.query(\"SELECT * FROM t WHERE x=%s\" % {v})",
        f"API_KEY = \"{sec}\"",
        f"password = \"{sec}\"",
        f"secret_token = '{sec}'",
        f"el.innerHTML = {v}",
        f"document.write({v})",
        f"token = str(random.randint(100000, 999999))",
        f"session_id = random.getrandbits(32)",
        f"os.chmod(path, 0o777)",
        f"resp = requests.get('http://api.example.com/data')",
        f"is_admin = True  # grant {v}",
        f"data = marshal.loads({v})",
        f"code = compile({v}, '<s>', 'exec')",
        f"user = request.args.get('q'); eval(user)",
        f"private_key = \"{sec}\"",
        f"node.innerHTML = user_input",
    ]


def _safe_templates(rng: random.Random) -> list[str]:
    v, w = rng.choice(_VARS), rng.choice(_VARS)
    return [
        f"result = ast.literal_eval({v})",
        f"total = sum(int(x) for x in {v}.split(','))",
        f"subprocess.run(['ls', {v}], shell=False, check=True)",
        f"subprocess.run(cmd_list, shell=False)",
        f"obj = json.loads({v})",
        f"cfg = yaml.safe_load({v})",
        f"h = hashlib.sha256({v}.encode()).hexdigest()",
        f"digest = hashlib.sha512({w}.encode()).hexdigest()",
        f"r = requests.get(url, verify=True, timeout=10)",
        f"app.run(debug=False, host='127.0.0.1')",
        f"cur.execute(\"SELECT * FROM users WHERE id=%s\", ({v},))",
        f"cur.execute(\"DELETE FROM t WHERE name=?\", ({v},))",
        f"db.query(\"SELECT * FROM t WHERE x=%s\", [{v}])",
        f"API_KEY = os.environ[\"API_KEY\"]",
        f"password = os.getenv(\"APP_PASSWORD\")",
        f"secret_token = os.environ.get(\"TOKEN\")",
        f"el.textContent = {v}",
        f"node.textContent = user_input",
        f"token = secrets.token_hex(32)",
        f"session_id = secrets.token_urlsafe(32)",
        f"os.chmod(path, 0o600)",
        f"resp = requests.get('https://api.example.com/data', timeout=5)",
        f"is_admin = user.has_role('admin')",
        f"data = json.loads({v}.decode())",
        f"name = str({v}).strip().lower()",
        f"items = [x for x in {v} if x is not None]",
        f"return jsonify({{'ok': True, 'count': len({w})}})",
        f"logger.info('processed %s records', len({v}))",
        f"password_hash = hashlib.pbkdf2_hmac('sha256', pw, salt, 200000)",
        f"if hmac.compare_digest(given, expected): grant()",
    ]


def generate_dataset(seed: int = SEED, per_template: int = 24):
    """Return (lines, labels) — balanced, deterministic for a given seed."""
    rng = random.Random(seed)
    lines: list[str] = []
    labels: list[int] = []
    for _ in range(per_template):
        for line in _vuln_templates(rng):
            lines.append(line); labels.append(1)
        for line in _safe_templates(rng):
            lines.append(line); labels.append(0)
    order = list(range(len(lines)))
    rng.shuffle(order)
    return [lines[i] for i in order], [labels[i] for i in order]


def _split(X, y, seed=SEED):
    """Stratified 60/20/20 train/val/test split, deterministic."""
    rng = random.Random(seed + 1)
    idx_by = {0: [], 1: []}
    for i, label in enumerate(y):
        idx_by[label].append(i)
    parts = ([], [], [])
    for idxs in idx_by.values():
        rng.shuffle(idxs)
        n = len(idxs)
        cuts = (int(n * 0.6), int(n * 0.8))
        for part, sl in zip(parts, (idxs[:cuts[0]], idxs[cuts[0]:cuts[1]],
                                    idxs[cuts[1]:])):
            part.extend(sl)
    return tuple(([X[i] for i in p], [y[i] for i in p]) for p in parts)


def _metrics(y_true, y_pred) -> dict:
    tp = sum(1 for a, b in zip(y_true, y_pred) if a == 1 and b == 1)
    fp = sum(1 for a, b in zip(y_true, y_pred) if a == 0 and b == 1)
    fn = sum(1 for a, b in zip(y_true, y_pred) if a == 1 and b == 0)
    tn = sum(1 for a, b in zip(y_true, y_pred) if a == 0 and b == 0)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    acc = (tp + tn) / len(y_true) if y_true else 0.0
    return {"precision": round(prec, 4), "recall": round(rec, 4),
            "f1": round(f1, 4), "accuracy": round(acc, 4),
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "support": len(y_true)}


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


# ------------------------------------------------------------------- models
class LogisticRegression:
    name = "logistic_regression"

    def __init__(self, epochs=600, lr=0.3, l2=1e-3):
        self.epochs, self.lr, self.l2 = epochs, lr, l2
        self.w: list[float] = []
        self.b = 0.0
        self.mean: list[float] = []
        self.std: list[float] = []

    def fit(self, X, y):
        d = len(X[0])
        self.mean = [sum(r[j] for r in X) / len(X) for j in range(d)]
        self.std = []
        for j in range(d):
            var = sum((r[j] - self.mean[j]) ** 2 for r in X) / len(X)
            self.std.append(math.sqrt(var) or 1.0)
        Z = [[(r[j] - self.mean[j]) / self.std[j] for j in range(d)] for r in X]
        self.w, self.b = [0.0] * d, 0.0
        n = len(Z)
        for _ in range(self.epochs):
            gw, gb = [0.0] * d, 0.0
            for row, label in zip(Z, y):
                err = _sigmoid(sum(wj * xj for wj, xj in zip(self.w, row))
                               + self.b) - label
                for j in range(d):
                    gw[j] += err * row[j]
                gb += err
            for j in range(d):
                self.w[j] -= self.lr * (gw[j] / n + self.l2 * self.w[j])
            self.b -= self.lr * gb / n
        return self

    def predict_proba_one(self, x):
        z = sum(self.w[j] * (x[j] - self.mean[j]) / self.std[j]
                for j in range(len(x))) + self.b
        return _sigmoid(z)

    def to_dict(self):
        return {"w": self.w, "b": self.b, "mean": self.mean, "std": self.std}

    @classmethod
    def from_dict(cls, d):
        m = cls(); m.w, m.b, m.mean, m.std = d["w"], d["b"], d["mean"], d["std"]
        return m


class GaussianNaiveBayes:
    name = "naive_bayes"

    def __init__(self, var_smoothing=1e-2):
        self.var_smoothing = var_smoothing
        self.priors: dict[int, float] = {}
        self.means: dict[int, list[float]] = {}
        self.vars: dict[int, list[float]] = {}

    def fit(self, X, y):
        d = len(X[0])
        for c in (0, 1):
            rows = [r for r, label in zip(X, y) if label == c]
            self.priors[c] = len(rows) / len(X)
            self.means[c] = [sum(r[j] for r in rows) / len(rows)
                             for j in range(d)]
            self.vars[c] = [
                sum((r[j] - self.means[c][j]) ** 2 for r in rows) / len(rows)
                + self.var_smoothing for j in range(d)]
        return self

    def predict_proba_one(self, x):
        logp = {}
        for c in (0, 1):
            lp = math.log(self.priors[c])
            for j, xj in enumerate(x):
                var = self.vars[c][j]
                lp += -0.5 * (math.log(2 * math.pi * var)
                              + (xj - self.means[c][j]) ** 2 / var)
            logp[c] = lp
        return _sigmoid(logp[1] - logp[0])

    def to_dict(self):
        return {"priors": {str(k): v for k, v in self.priors.items()},
                "means": {str(k): v for k, v in self.means.items()},
                "vars": {str(k): v for k, v in self.vars.items()}}

    @classmethod
    def from_dict(cls, d):
        m = cls()
        m.priors = {int(k): v for k, v in d["priors"].items()}
        m.means = {int(k): v for k, v in d["means"].items()}
        m.vars = {int(k): v for k, v in d["vars"].items()}
        return m


def _gini(counts) -> float:
    n = sum(counts)
    return 1.0 - sum((c / n) ** 2 for c in counts) if n else 0.0


class DecisionTree:
    name = "decision_tree"

    def __init__(self, max_depth=7, min_leaf=4, max_features=None, seed=SEED):
        self.max_depth, self.min_leaf = max_depth, min_leaf
        self.max_features, self.seed = max_features, seed
        self.tree: dict = {}

    def fit(self, X, y):
        self.tree = self._build(X, y, list(range(len(X))), 0,
                                random.Random(self.seed))
        return self

    def _build(self, X, y, idx, depth, rng):
        pos = sum(y[i] for i in idx)
        node = {"proba": pos / len(idx), "n": len(idx)}
        if (depth >= self.max_depth or pos == 0 or pos == len(idx)
                or len(idx) < 2 * self.min_leaf):
            return node
        d = len(X[0])
        feats = list(range(d))
        if self.max_features and self.max_features < d:
            feats = rng.sample(feats, self.max_features)
        best = None  # (gain, feature, threshold)
        base = _gini([len(idx) - pos, pos])
        for j in feats:
            vals = sorted({X[i][j] for i in idx})
            if len(vals) < 2:
                continue
            if len(vals) > 13:  # quantile-ish candidate thresholds
                vals = [vals[int(k * (len(vals) - 1) / 12)] for k in range(13)]
            thresholds = [(a + b) / 2 for a, b in zip(vals, vals[1:]) if a != b]
            for t in thresholds:
                ln = lp = 0
                for i in idx:
                    if X[i][j] <= t:
                        ln += 1; lp += y[i]
                rn, rp = len(idx) - ln, pos - lp
                if ln < self.min_leaf or rn < self.min_leaf:
                    continue
                gain = base - (ln / len(idx)) * _gini([ln - lp, lp]) \
                    - (rn / len(idx)) * _gini([rn - rp, rp])
                if best is None or gain > best[0]:
                    best = (gain, j, t)
        if best is None or best[0] <= 1e-9:
            return node
        _, j, t = best
        left = [i for i in idx if X[i][j] <= t]
        right = [i for i in idx if X[i][j] > t]
        node.update({"feature": j, "threshold": t,
                     "left": self._build(X, y, left, depth + 1, rng),
                     "right": self._build(X, y, right, depth + 1, rng)})
        return node

    def predict_proba_one(self, x):
        node = self.tree
        while "feature" in node:
            node = node["left"] if x[node["feature"]] <= node["threshold"] \
                else node["right"]
        return node["proba"]

    def to_dict(self):
        return {"tree": self.tree, "max_depth": self.max_depth}

    @classmethod
    def from_dict(cls, d):
        m = cls(max_depth=d.get("max_depth", 7)); m.tree = d["tree"]
        return m


class RandomForestLite:
    name = "random_forest_lite"

    def __init__(self, n_trees=25, max_depth=8, seed=SEED):
        self.n_trees, self.max_depth, self.seed = n_trees, max_depth, seed
        self.trees: list[DecisionTree] = []

    def fit(self, X, y):
        rng = random.Random(self.seed)
        d = len(X[0])
        max_feats = max(3, int(math.sqrt(d)) + 2)
        self.trees = []
        for t in range(self.n_trees):
            idx = [rng.randrange(len(X)) for _ in range(len(X))]
            tree = DecisionTree(max_depth=self.max_depth, min_leaf=3,
                                max_features=max_feats, seed=self.seed + t)
            tree.fit([X[i] for i in idx], [y[i] for i in idx])
            self.trees.append(tree)
        return self

    def predict_proba_one(self, x):
        return sum(t.predict_proba_one(x) for t in self.trees) / len(self.trees)

    def to_dict(self):
        return {"trees": [t.to_dict() for t in self.trees]}

    @classmethod
    def from_dict(cls, d):
        m = cls(n_trees=len(d["trees"]))
        m.trees = [DecisionTree.from_dict(t) for t in d["trees"]]
        return m


class MLP:
    """One tanh hidden layer, sigmoid output, full-batch backprop."""
    name = "mlp_neural_net"

    def __init__(self, hidden=12, epochs=140, lr=0.25, seed=SEED):
        self.hidden, self.epochs, self.lr, self.seed = hidden, epochs, lr, seed
        self.W1: list[list[float]] = []
        self.b1: list[float] = []
        self.W2: list[float] = []
        self.b2 = 0.0
        self.mean: list[float] = []
        self.std: list[float] = []

    def fit(self, X, y):
        rng = random.Random(self.seed)
        d, h, n = len(X[0]), self.hidden, len(X)
        self.mean = [sum(r[j] for r in X) / n for j in range(d)]
        self.std = []
        for j in range(d):
            var = sum((r[j] - self.mean[j]) ** 2 for r in X) / n
            self.std.append(math.sqrt(var) or 1.0)
        Z = [[(r[j] - self.mean[j]) / self.std[j] for j in range(d)] for r in X]
        scale = math.sqrt(2.0 / (d + h))
        self.W1 = [[rng.uniform(-scale, scale) for _ in range(h)]
                   for _ in range(d)]
        self.b1 = [0.0] * h
        self.W2 = [rng.uniform(-scale, scale) for _ in range(h)]
        self.b2 = 0.0
        for _ in range(self.epochs):
            gW1 = [[0.0] * h for _ in range(d)]
            gb1, gW2, gb2 = [0.0] * h, [0.0] * h, 0.0
            for row, label in zip(Z, y):
                hid = [math.tanh(sum(row[j] * self.W1[j][k] for j in range(d))
                                 + self.b1[k]) for k in range(h)]
                out = _sigmoid(sum(hid[k] * self.W2[k] for k in range(h))
                               + self.b2)
                d_out = out - label
                for k in range(h):
                    gW2[k] += d_out * hid[k]
                gb2 += d_out
                for k in range(h):
                    d_hid = d_out * self.W2[k] * (1.0 - hid[k] ** 2)
                    gb1[k] += d_hid
                    for j in range(d):
                        gW1[j][k] += d_hid * row[j]
            step = self.lr / n
            for j in range(d):
                for k in range(h):
                    self.W1[j][k] -= step * gW1[j][k]
            for k in range(h):
                self.b1[k] -= step * gb1[k]
                self.W2[k] -= step * gW2[k]
            self.b2 -= step * gb2
        return self

    def predict_proba_one(self, x):
        z = [(x[j] - self.mean[j]) / self.std[j] for j in range(len(x))]
        hid = [math.tanh(sum(z[j] * self.W1[j][k] for j in range(len(z)))
                         + self.b1[k]) for k in range(self.hidden)]
        return _sigmoid(sum(hid[k] * self.W2[k] for k in range(self.hidden))
                        + self.b2)

    def to_dict(self):
        return {"W1": self.W1, "b1": self.b1, "W2": self.W2, "b2": self.b2,
                "mean": self.mean, "std": self.std, "hidden": self.hidden}

    @classmethod
    def from_dict(cls, d):
        m = cls(hidden=d["hidden"])
        m.W1, m.b1, m.W2, m.b2 = d["W1"], d["b1"], d["W2"], d["b2"]
        m.mean, m.std = d["mean"], d["std"]
        return m


class IsolationAnomaly:
    """Isolation-forest-lite trained on safe lines; short path = anomalous."""
    name = "isolation_anomaly"

    # Anomaly detection over the security-relevant feature subspace only;
    # style features (length, entropy, ...) would dilute the isolation.
    FEATURE_SUBSET = [6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
                      20, 22]

    def __init__(self, n_trees=60, subsample=64, seed=SEED):
        self.n_trees, self.subsample, self.seed = n_trees, subsample, seed
        self.feature_subset = list(self.FEATURE_SUBSET)
        self.trees: list[dict] = []
        self.threshold = 0.5
        self._c = 1.0

    @staticmethod
    def _avg_path(n: int) -> float:
        if n <= 1:
            return 0.0
        return 2.0 * (math.log(n - 1) + 0.5772156649) - 2.0 * (n - 1) / n

    def fit(self, X, y):
        safe = [r for r, label in zip(X, y) if label == 0] or X
        rng = random.Random(self.seed)
        size = min(self.subsample, len(safe))
        self._c = self._avg_path(size) or 1.0
        max_depth = int(math.ceil(math.log2(size))) if size > 1 else 1
        self.trees = []
        for _ in range(self.n_trees):
            sample = rng.sample(safe, size)
            self.trees.append(self._build(sample, 0, max_depth, rng))
        scores = sorted(self.anomaly_score(r) for r in safe)
        # Calibrate: flag the most anomalous ~20% of safe training lines.
        self.threshold = scores[min(len(scores) - 1, int(0.80 * len(scores)))]
        return self

    def _build(self, rows, depth, max_depth, rng):
        node = {"n": len(rows)}
        if len(rows) <= 1 or depth >= max_depth:
            return node
        d = len(rows[0])
        candidates = [j for j in self.feature_subset if j < d
                      and min(r[j] for r in rows) < max(r[j] for r in rows)]
        if not candidates:
            return node
        j = rng.choice(candidates)
        lo = min(r[j] for r in rows)
        hi = max(r[j] for r in rows)
        t = rng.uniform(lo, hi)
        left = [r for r in rows if r[j] <= t]
        right = [r for r in rows if r[j] > t]
        if not left or not right:
            return node
        node.update({"feature": j, "threshold": t,
                     "left": self._build(left, depth + 1, max_depth, rng),
                     "right": self._build(right, depth + 1, max_depth, rng)})
        return node

    def _path(self, node, x, depth=0):
        if "feature" not in node:
            return depth + self._avg_path(node["n"])
        nxt = node["left"] if x[node["feature"]] <= node["threshold"] \
            else node["right"]
        return self._path(nxt, x, depth + 1)

    def anomaly_score(self, x) -> float:
        avg = sum(self._path(t, x) for t in self.trees) / len(self.trees)
        return 2.0 ** (-avg / self._c)

    def predict_proba_one(self, x):
        # Squash score around the calibrated threshold into (0, 1).
        return _sigmoid(12.0 * (self.anomaly_score(x) - self.threshold))

    def to_dict(self):
        return {"trees": self.trees, "threshold": self.threshold,
                "c": self._c, "feature_subset": self.feature_subset}

    @classmethod
    def from_dict(cls, d):
        m = cls(n_trees=len(d["trees"]))
        m.trees, m.threshold, m._c = d["trees"], d["threshold"], d["c"]
        m.feature_subset = d.get("feature_subset", list(cls.FEATURE_SUBSET))
        return m


_MODEL_CLASSES = [LogisticRegression, GaussianNaiveBayes, DecisionTree,
                  RandomForestLite, MLP, IsolationAnomaly]
_CLASS_BY_NAME = {c.name: c for c in _MODEL_CLASSES}


# ----------------------------------------------------------------- ensemble
class Ensemble:
    """Weighted soft-voting ensemble over all trainable models."""

    def __init__(self, models=None, weights=None, metrics=None, seed=SEED):
        self.models: dict[str, object] = models or {}
        self.weights: dict[str, float] = weights or {}
        self.metrics = metrics or {}
        self.seed = seed

    def votes(self, line: str) -> dict[str, float]:
        x = extract_features(line)
        return {name: round(m.predict_proba_one(x), 4)
                for name, m in self.models.items()}

    def predict_proba(self, line: str) -> float:
        v = self.votes(line)
        total = sum(self.weights.get(k, 1.0) for k in v) or 1.0
        return sum(v[k] * self.weights.get(k, 1.0) for k in v) / total

    def predict(self, line: str) -> dict:
        v = self.votes(line)
        total = sum(self.weights.get(k, 1.0) for k in v) or 1.0
        proba = sum(v[k] * self.weights.get(k, 1.0) for k in v) / total
        return {"label": "vulnerable" if proba >= 0.5 else "safe",
                "probability": round(proba, 4),
                "votes": v,
                "weights": {k: round(self.weights.get(k, 1.0), 4) for k in v}}

    def to_dict(self) -> dict:
        return {"format": "patchguard-ml-v1", "seed": self.seed,
                "feature_names": FEATURE_NAMES,
                "weights": self.weights, "metrics": self.metrics,
                "models": {name: m.to_dict()
                           for name, m in self.models.items()}}

    @classmethod
    def from_dict(cls, d: dict) -> "Ensemble":
        if d.get("feature_names") != FEATURE_NAMES:
            raise ValueError("saved model feature set does not match code")
        models = {name: _CLASS_BY_NAME[name].from_dict(state)
                  for name, state in d["models"].items()}
        return cls(models=models, weights=d.get("weights", {}),
                   metrics=d.get("metrics", {}), seed=d.get("seed", SEED))


def save_models(ensemble: Ensemble, model_dir=None) -> Path:
    directory = Path(model_dir) if model_dir else DEFAULT_MODEL_DIR
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / MODEL_FILE
    path.write_text(json.dumps(ensemble.to_dict()), encoding="utf-8")
    return path


def load_models(model_dir=None) -> Ensemble:
    directory = Path(model_dir) if model_dir else DEFAULT_MODEL_DIR
    path = directory / MODEL_FILE
    return Ensemble.from_dict(json.loads(path.read_text(encoding="utf-8")))


_ENSEMBLE: Ensemble | None = None


def train_all(seed: int = SEED, model_dir=None, save: bool = True) -> dict:
    """Train every model + ensemble; return held-out test metrics dict.

    Also saves JSON weights to ``model_dir`` (default
    ``workspace/patchguard/models/``) unless ``save=False``.
    """
    global _ENSEMBLE
    lines, labels = generate_dataset(seed=seed)
    X = [extract_features(line) for line in lines]
    (Xtr, ytr), (Xva, yva), (Xte, yte) = _split(X, labels, seed=seed)

    models, val_f1 = {}, {}
    for cls in _MODEL_CLASSES:
        model = cls(seed=seed) if "seed" in cls.__init__.__code__.co_varnames \
            else cls()
        model.fit(Xtr, ytr)
        models[cls.name] = model
        val_pred = [1 if model.predict_proba_one(x) >= 0.5 else 0 for x in Xva]
        val_f1[cls.name] = _metrics(yva, val_pred)["f1"]

    # Ensemble weights from validation F1 (never from the test split).
    weights = {name: max(f1, 0.05) ** 2 for name, f1 in val_f1.items()}
    ensemble = Ensemble(models=models, weights=weights, seed=seed)

    metrics: dict = {}
    for name, model in models.items():
        pred = [1 if model.predict_proba_one(x) >= 0.5 else 0 for x in Xte]
        metrics[name] = _metrics(yte, pred)
    ens_pred = []
    for x in Xte:
        votes = {name: m.predict_proba_one(x) for name, m in models.items()}
        total = sum(weights.values())
        proba = sum(votes[k] * weights[k] for k in votes) / total
        ens_pred.append(1 if proba >= 0.5 else 0)
    metrics["ensemble"] = _metrics(yte, ens_pred)
    ensemble.metrics = metrics

    result = {
        "seed": seed,
        "dataset": {"total": len(lines), "vulnerable": sum(labels),
                    "safe": len(labels) - sum(labels),
                    "train": len(ytr), "validation": len(yva),
                    "test": len(yte), "synthetic": True},
        "feature_names": FEATURE_NAMES,
        "validation_f1": val_f1,
        "weights": {k: round(v, 4) for k, v in weights.items()},
        "metrics": metrics,
    }
    if save:
        result["saved_to"] = str(save_models(ensemble, model_dir))
    _ENSEMBLE = ensemble
    return result


def get_ensemble() -> Ensemble:
    """Cached ensemble: memory, else saved JSON, else train fresh."""
    global _ENSEMBLE
    if _ENSEMBLE is not None:
        return _ENSEMBLE
    try:
        _ENSEMBLE = load_models()
    except (OSError, ValueError, KeyError):
        train_all()
    return _ENSEMBLE


def predict(line: str, ensemble: Ensemble | None = None) -> dict:
    """Predict one code line: {label, probability, votes, weights}."""
    return (ensemble or get_ensemble()).predict(line)


__all__ = ["FEATURE_NAMES", "SEED", "DEFAULT_MODEL_DIR", "extract_features",
           "generate_dataset", "LogisticRegression", "GaussianNaiveBayes",
           "DecisionTree", "RandomForestLite", "MLP", "IsolationAnomaly",
           "Ensemble", "train_all", "save_models", "load_models",
           "get_ensemble", "predict"]
