# PatchGuard — Architecture & Workflow Report

> **Version covered:** PatchGuard `0.4.0` (`pyproject.toml`, `src/patchguard/__init__.py`)
> **Author of the system:** Om K. Patil · **Licence:** MIT (`LICENSE`)
> **Report basis:** every source file in this repository was read before writing
> (18 Python modules, 4 test files, `web/index.html` + `app.js` + `styles.css`,
> README and the three companion reports). No code was changed for this report.
> Note: `server.py`, `database.py`, `deepagents.py`, `mlmodels.py` and the web
> assets landed while this report was being written; they were then read and
> integrated below, so the report describes the full current system.
> **Verified while writing:** `PYTHONPATH=src python3 -m unittest discover -s tests`
> → **103 tests, OK** (~30 s, Python 3.12.3; most of the time is ML training in
> tests); `--doctor` → 132 rules; `--genome-benchmark` → P/R/F1 = 1.0 on its
> 6+6 built-in samples (see §13.2 for why that must not be over-claimed);
> saved ML ensemble metrics are on synthetic data (§13.3).

### How to read the status labels (important, honest)

The full system now exists in code: offline CLI/library core, HTTP backend
(`server.py`), SQLite database layer (`database.py`), planner+specialist
deep agents (`deepagents.py`), trainable multi-model ML (`mlmodels.py`), and
the web console (`web/index.html` + `styles.css` + `app.js`). One integration
gap remains and is flagged wherever it matters: **the server does not yet
persist to the database** — its stats are in-memory counters and trained
weights live in `models/patchguard_ml.json`; `database.py` is a complete,
tested library awaiting wiring (§9.4). Labels:

| Tag | Meaning |
|---|---|
| **[EXISTS]** | Implemented in code today; file/function named. |
| **[UI CONTRACT]** | Behaviour the console markup/JS expects from the API (now implemented by `server.py`). |
| **[PROPOSED]** | Design recommendation / next step. Not code. |

## 1. What PatchGuard is

PatchGuard is an **offline, deterministic, CodeRabbit-style code-review agent**:
feed it a unified git diff (or a whole folder), get back a walkthrough,
line-anchored findings with fixes, a 0–100 risk score, a posture score, and a
verdict — `approve` / `comment` / `request_changes` — with **zero API keys,
zero network calls in the review path, zero third-party dependencies, and
zero cost** (Python ≥3.10 standard library only; `dependencies = []`).

On top of the diff reviewer sit four original, Cyphex-inspired layers
(ideas only — see §15.3 for the licence reasoning; no Cyphex code was copied):

1. **Advanced review** (`advanced.py`) — verify gate, patch memory, attack
   chains, enclosing-context extraction, regression-test generation, benchmark.
2. **DeepAgents + council** (`cyphex.py`) — 10 static vulnerability-class
   specialists with hypothesis planning and a deterministic oracle; a
   3-reviewer council with a fact-checker; reasoning trees.
3. **Trainable behavioural genome** (`cyphex.py`) — a 15-dimension payload
   feature model that learns "normal" and scores anomalies, with a benchmark
   and red/blue co-evolution loop.
4. **Defensive generators/ingesters** — template auto-fix dry-run diffs, RASP
   shield snippets, sandbox Dockerfile *plans*, Semgrep/Nuclei result
   ingestion, offline network-inventory analysis, watch snapshots.

Plus a **premium local web console** (`web/`) **[EXISTS]** for reviewing
diffs, scanning paths, interrogating agents and managing trainable models in
the browser, backed by a same-origin `/api/*` stdlib HTTP service
(`server.py`), a SQLite persistence layer (`database.py`), a
planner→specialists→fact-checker→council deep-agent pipeline
(`deepagents.py`), and a 6-model trainable ensemble (`mlmodels.py`).

### 1.1 Design principles (as implemented, not aspirational)

| # | Principle | Where it is enforced |
|---|---|---|
| P1 | **Offline by default.** Reviewing never touches the network. The only online path is an explicit `--check-updates <https-manifest>`. | `updates.py` is the only module importing `urllib`; `doctor()` reports `network_in_review: False` |
| P2 | **Deterministic.** Same diff + same config ⇒ byte-identical findings, sorted by `(-severity.rank, path, line)`. | `rules.run_rules`, `engine.review_diff` |
| P3 | **Read-only.** It never mutates a repo, never writes source, never posts a review, never executes downloaded content. | `cli._git_diff` (read-only `git diff`), `autofix_text` (dry-run diff), `github.pr_review_payload` (dry-run), `updates.download_pack` (verify-then-write, never execute), `sandbox_plan` (plan only) |
| P4 | **Added-lines only** for diffs (like a real PR reviewer); whole-tree mode is a separate explicit `--scan`. | `FileDiff.added_lines`, `cyphex.scan_path` |
| P5 | **Never echo secrets/PII back.** Snippets are redacted before any report format sees them. | `rules.redact()` applied at finding creation |
| P6 | **No invented findings.** LLM/council layers drop findings anchored to files not in the diff. | `llm.parse_llm_findings`, `cyphex.council_review` fact-checker |
| P7 | **Human applies fixes.** Auto-fix is a dry-run diff; the verify gate then proves the fix. | `autofix_text` → human → `advanced.verify_patch` |
| P8 | **Compliance rules are prompts, not legal advice.** India gov-norm rules flag copy/code for CA/lawyer verification. | `catalog.py` header, `SECURITY_COVERAGE.md` |
| P9 | **Zero-dependency.** Everything is stdlib (`re`, `ast`, `hashlib`, `json`, `statistics`, `difflib`, `fnmatch`, `argparse`, `subprocess` for `git diff`). | `pyproject.toml` |
| P10 | **Honest labelling.** Synthetic/tiny benchmarks say so; "agents" are static specialists, not LLM agents; posture/risk are heuristics. | docstrings in `cyphex.py`, README "Honest limits", §16 here |

### 1.2 Non-goals (deliberate)

- **Not a DAST/attack tool.** It never sends payloads, probes ports, deploys
  sandboxes, or runs containers. `mutate_payload` exists only to test one's
  own detector; `network_inventory_analysis` works on an inventory you supply.
- **Not an auto-patcher.** No silent source rewrites, ever.
- **Not a hosted SaaS (today).** The console is designed local/same-origin:
  "Your diff never leaves this host" (`web/index.html` rail note).
- **Not merged into Replica** or any other project without explicit approval
  (README).

---

## 2. Repository map **[EXISTS]**

```
patchguard/
├── pyproject.toml                  # setuptools, src-layout, console script `patchguard`, 0 deps
├── README.md / ARCHITECTURE.md     # user docs / this report
├── PATCHGUARD_REPORT.md            # earlier project report
├── SECURITY_COVERAGE.md            # threat / phishing / gov-norm coverage
├── CYPHEX_COMPARISON.md            # Cyphex inspection + what was/wasn't borrowed
├── SYSTEM_CHECK_2027-01-01.md      # self-scan + false-positive fixes log
├── LICENSE                         # MIT © 2026 Om K. Patil
├── .patchguard.json                # self-scan config (ignores catalog/rules/tests/docs…)
├── .reviewagent.example.json       # example user config
├── examples/sample.diff            # risky sample (secret + eval + mutable default)
├── models/patchguard_ml.json       # trained ensemble weights+metrics (JSON, ~126 KB)
├── src/patchguard/
│   ├── __init__.py        (7)      # public API re-exports, __version__ = 0.4.0
│   ├── __main__.py        (2)      # python -m patchguard
│   ├── models.py         (68)      # Severity, DiffLine, FileDiff, Finding, ReviewResult
│   ├── config.py         (28)      # Config dataclass + strict JSON loader
│   ├── diff.py           (58)      # unified-diff parser
│   ├── catalog.py       (134)      # 115 catalog rule tuples (SEC/PHISH/GOV)
│   ├── rules.py         (226)      # 17 hand-written rules + engine + redaction + absence checks
│   ├── engine.py         (24)      # review_diff(): parse → rules → risk → verdict
│   ├── report.py         (41)      # Markdown / JSON / SARIF renderers
│   ├── github.py         (16)      # GitHub "Create a review" payload (dry-run)
│   ├── llm.py            (40)      # optional BYO-LLM prompt builder + strict validator
│   ├── updates.py        (47)      # explicit-only HTTPS rule-pack check/download
│   ├── advanced.py      (135)      # verify gate, patch memory, chains, benchmark, doctor
│   ├── cyphex.py        (371)      # static DeepAgents, genome, council, scan, autofix, RASP…
│   ├── deepagents.py    (506)      # planner + 10 specialists (29 DA rules) + fact-check + council
│   ├── mlmodels.py      (764)      # 6 trainable models + ensemble + synthetic dataset
│   ├── database.py      (964)      # SQLite layer: 7 tables, migrations, CRUD, stats, audit
│   ├── server.py       (1027)      # stdlib HTTP backend + static console + 7 API routes
│   └── cli.py           (104)      # argparse CLI, all modes, exit-code gate
├── tests/
│   ├── test_patchguard.py (299)    # core: diff/rules/reports/llm/config/catalog/advanced/cyphex
│   ├── test_database.py   (232)    # schema, CRUD, injection-safety, cascade, stats
│   ├── test_ml_agents.py  (227)    # dataset, training, ensemble, deep agents, fact-check
│   └── test_server.py     (312)    # HTTP API, security headers, scan guard, train/agents
└── web/
    ├── index.html       (300)      # console shell (sections 01–05)
    ├── styles.css       (317)      # dark/light premium theme, no external assets
    └── app.js           (940)      # API client, charts, findings triage, demo mode
```

Line counts in parentheses. Total: **~4,560 lines** of Python source,
1,070 lines of tests, 1,557 lines of web front end. Still zero third-party
dependencies anywhere (stdlib `sqlite3`/`http.server` included).

## 3. System context & component architecture

### 3.1 Context diagram

```mermaid
flowchart LR
    DEV["Developer / reviewer"] -->|paste diff, load .diff| UI["Web console<br/>web/ console [EXISTS]"]
    DEV -->|CLI flags| CLI["patchguard CLI<br/>cli.py [EXISTS]"]
    CI["CI pipeline"] -->|exit code gate| CLI
    GIT["Local git repo"] -->|read-only git diff| CLI
    UI -->|same-origin /api/* JSON| API["Local HTTP backend<br/>server.py [EXISTS §8.3]"]
    API --> CORE["Review core<br/>engine + rules + catalog"]
    CLI --> CORE
    CORE --> AGENTS["DeepAgents + council<br/>cyphex.py"]
    CORE --> ADV["Verify gate / chains / memory<br/>advanced.py"]
    CORE --> GENOME["Behavioural genome<br/>trainable model"]
    API -.->|not wired yet §9.4| DB[("SQLite store<br/>database.py [EXISTS §9]")]
    CORE -.->|optional, caller-run| LLM["Bring-your-own LLM<br/>llm.py validator only"]
    CLI -.->|explicit --check-updates only| UPD["HTTPS rule-pack manifest<br/>updates.py"]
    CORE --> OUT["Markdown · JSON · SARIF ·<br/>GitHub payload (dry-run)"]
    EXT["Semgrep / Nuclei JSON"] -.->|ingest, offline| CORE
```

### 3.2 Layered view (ASCII)

```
┌────────────────────────────────────────────────────────────────────┐
│ PRESENTATION                                                       │
│  CLI (cli.py)            Web console (web/ html+css+js) [EXISTS]   │
│  stdout / --out file     rail nav · KPIs · canvas charts · tabs    │
├────────────────────────────────────────────────────────────────────┤
│ APPLICATION / ORCHESTRATION                                        │
│  engine.review_diff      cyphex.scan_path     advanced.verify_patch│
│  cli.main mode dispatch  council_review       deep_agents_report   │
├────────────────────────────────────────────────────────────────────┤
│ DOMAIN                                                             │
│  models (Severity/Finding/ReviewResult)   config (Config)          │
│  diff.parse_diff                          rules.run_rules          │
│  catalog.CATALOG (115 tuples)             rules._file_level_checks │
├────────────────────────────────────────────────────────────────────┤
│ INTELLIGENCE (deterministic, offline)                              │
│  10 DeepAgents + oracle + hypotheses      council + fact-checker   │
│  Genome (15-dim z-score, trainable)       coevolve / benchmark     │
│  PatchMemory (semantic hash)              attack_chains            │
│  autofix templates · RASP snippet · sandbox plan · ingest adapters │
├────────────────────────────────────────────────────────────────────┤
│ OUTPUT ADAPTERS                                                    │
│  report.to_markdown / to_json / to_sarif  github.pr_review_payload │
├────────────────────────────────────────────────────────────────────┤
│ PERSISTENCE                                                        │
│  database.py SQLite (7 tables) [EXISTS, not yet wired to server]   │
│  models/patchguard_ml.json weights · PatchMemory JSON · --out      │
├────────────────────────────────────────────────────────────────────┤
│ EXTERNAL (all explicit, none in review path)                       │
│  git (subprocess, read-only) · HTTPS manifest (updates.py)         │
│  caller-run LLM (llm.py validates) · Semgrep/Nuclei files (ingest) │
└────────────────────────────────────────────────────────────────────┘
```

### 3.3 Dependency rules **[EXISTS]**

- `models` and `config` depend on nothing internal (leaf modules).
- `catalog` is pure data (tuples); `rules` compiles it into `Rule` objects.
- `engine` = `diff` + `rules` + `models` + `config` only — the core review
  path imports nothing from `cyphex`/`advanced`/`llm`/`updates`.
- `cyphex` and `advanced` depend on the core, never the reverse
  (`advanced.verify_patch`/`benchmark` import `engine` lazily inside the
  function to avoid cycles; `cli` lazily imports `cyphex`/`advanced`/`updates`
  per mode, so a plain review doesn't even load them).
- `report`/`github` depend only on `models` (+ `report` for the GitHub body).
- The web console depends only on the HTTP contract (§8), never on Python
  internals — backend can be reimplemented without touching the UI.

---

## 4. Core workflow: diff review **[EXISTS]**

```mermaid
sequenceDiagram
    actor U as Developer / CI
    participant CLI as cli.main
    participant E as engine.review_diff
    participant D as diff.parse_diff
    participant R as rules.run_rules
    participant O as report / github
    U->>CLI: --diff f.diff | --repo . --rev HEAD | stdin
    CLI->>CLI: read text / git diff (read-only, 60s timeout)
    CLI->>E: review_diff(text, Config.load(--config))
    E->>D: parse_diff(text)
    D-->>E: list[FileDiff] (add/del/context + line numbers)
    E->>R: run_rules(files, config)
    R-->>E: list[Finding] (redacted snippets, sorted)
    E->>E: risk = min(100, Σ severity.weight)<br/>verdict from worst severity
    E-->>CLI: ReviewResult
    CLI->>O: markdown | json | sarif | github payload
    CLI-->>U: report + exit 1 if any finding ≥ --fail-on (default high)
```

Step-by-step data flow:

1. **Ingest.** `--diff PATH` (`-` = stdin), `--repo PATH --rev REV`
   (default `HEAD`; `subprocess.run(["git","-C",repo,"diff",rev])`, 60 s
   timeout, stderr truncated to 500 chars on failure), or bare stdin.
2. **Parse** (`diff.parse_diff`): tolerant unified-diff parser. Handles
   `diff --git` headers, bare `---`/`+++` diffs, new/deleted/binary files,
   `/dev/null`, hunk headers `@@ -a,b +c,d @@`, and tracks exact
   `new_lineno`/`old_lineno` per line. Malformed input degrades to fewer
   files, never an exception (tested: empty/garbage input).
3. **Rule pass** (`rules.run_rules`): for each non-binary, non-deleted,
   non-ignored file, every **added** line is tested against all 132 rules
   (§6), with three precision guards:
   - *Prose guard* — comment/docstring/block-comment lines are detected
     (`_prose_lines`, tracking Python triple-quotes and `/* */` across
     consecutive added lines); code-pattern rules don't fire on prose, but
     secret/PII/TODO rules (`ALWAYS_RULES`) still do — a leaked key in a
     comment is still a leak.
   - *Code-view guard* — for `CODE_VIEW_RULES` (eval, shell, pickle, XSS
     sinks, …) string literals are blanked and the trailing comment is cut
     (`_code_view`), so `"never eval()"` in a string cannot fire SEC002,
     while content rules (secrets, phishing copy, SQL f-strings) still match
     the original line where their evidence lives.
   - *Doc guard* — code-pattern rules never fire on `.md/.txt/.rst` prose.
4. **File-level checks**: `QUAL004` (file additions > `max_file_additions`,
   default 800), `QUAL005` (code changed, no test file touched), and the
   absence checks in `_file_level_checks` (§6.4).
5. **Score & verdict** (`engine.review_diff`): risk = `min(100, Σ weight)`
   with weights critical 40 / high 25 / medium 10 / low 3 / info 1.
   Any critical/high ⇒ `request_changes`; any finding ⇒ `comment`;
   none ⇒ `approve`. Optional validated LLM findings merge in before
   scoring (`extra_findings`), re-sorted.
6. **Render**: Markdown PR-comment, JSON, SARIF 2.1.0 (GitHub code
   scanning), or a dry-run GitHub review payload (§7).
7. **Gate**: exit code 1 iff any finding's rank ≥ `--fail-on` threshold
   (default `high`), else 0 — this is the CI contract.

**Worked example [EXISTS]:** `examples/sample.diff` → verdict
`request_changes`, risk **93/100**, 4 findings: SEC001 hardcoded secret
(critical, snippet shown as `API_KEY = "<redacted>"`), SEC002 `eval`
(critical), BUG002 mutable default (medium), QUAL001 debug `print` (low).

### 4.1 Other workflows **[EXISTS]**

| Workflow | Entry | Flow |
|---|---|---|
| Whole-tree SAST | `--scan PATH` | `cyphex.scan_path` walks the tree (skips `.git/node_modules/__pycache__/.venv/venv/dist/build`, ≤2000 files, ≤512 KB/file, 20 extensions), treats every line as "added", runs the same rules with `require_tests=False`, huge `max_file_additions`; returns `ReviewResult` + posture (+ agents/council if flagged). JSON only. |
| DeepAgents | `--agents` (+ `--diff`/`--scan`, JSON) | Findings → 10 specialists → per-finding oracle decisions + top-8 hypotheses (§10). |
| Council | `--council` (JSON) | 3 category reviewers vote; fact-checker drops findings whose path isn't in the diff (§10.3). |
| Attack chains | `--chains` (JSON) | Same-file correlation into compound-risk narratives (§11). |
| Verify gate | `--verify-after AFTER.diff` (before via `--diff`/stdin) | Re-review both; PASS iff findings fixed, none new, no suppression comment added, ≤200 added lines, Python fragments parse (§11). Exit 0/1. |
| Auto-fix | `--autofix FILE` | 10 template substitutions → dry-run unified diff JSON; never writes (§11). |
| Genome | `--genome-benchmark`, `--coevolve` | Train on built-in normal samples; report P/R/F1/FPR; red/blue generations (§13). |
| RASP / sandbox | `--rasp js\|py`, `--sandbox-plan PATH` | Print generated shield snippet / framework detect + proposed Dockerfile; executes nothing. |
| Updates | `--check-updates URL [--download-pack PATH]` | HTTPS manifest fetch, version compare; optional SHA-256-verified pack download, never executed (§14). |
| Doctor | `--doctor` | JSON health: Python version, offline flags, rule counts by category. |
| LLM layer | library only | `build_prompt` → caller calls own provider → `parse_llm_findings` validates → `review_diff(extra_findings=…)` (§12). |

CLI dispatch order in `cli.main` (matters for flag combinations):
genome/coevolve/rasp/sandbox/autofix → scan → check-updates → doctor →
verify-after → normal review. `--chains/--agents/--council` only enrich
`--format json` output; with other formats they are silently ignored
(known wart, §16).

---

## 5. UI / UX — the web console

### 5.1 What exists today **[EXISTS]**

`web/index.html` (300 lines) is a complete, accessibility-conscious
single-page console shell; `web/styles.css` (317) and `web/app.js` (940)
implement it fully — **no CDN, no trackers, no web fonts** (inline SVG
favicon/brand mark, system font stacks), talking to the same-origin
`/api/*` backend in `server.py`. The CSS defines a distinctive dark theme
(deep green-black `#0a0e0b`, signal lime `#c8f169`, severity palette,
grid+grain backdrop) with a full light theme under
`html[data-theme="light"]`; app.js persists the theme choice in
`localStorage` (`patchguard-theme`). Everything below is read directly from
the markup/JS: ids, ARIA, copy, and endpoint hints printed in the UI itself.

### 5.2 Layout & information architecture

```
┌──────────────┬──────────────────────────────────────────────────────┐
│ RAIL (aside) │ TOPBAR  "Don't merge blind." + lede + API/clock/⌨    │
│  brand       │ ALERT   backend-unreachable → demo-data fallback      │
│  01 Overview │ 01 OVERVIEW   KPI grid + 3 canvas charts + raw JSON  │
│  02 Review   │ 02 PATCH REVIEW  diff editor / scan-path tabs        │
│  03 Findings │                 + verdict brief panel                │
│  03  (count) │ 03 FINDINGS   search · severity filter · sort · list │
│  04 Agents   │ 04 AGENTS     agent cards grid                       │
│  05 Models   │ 05 MODELS     model cards · Train model · reload     │
│  health card │ FOOTER  endpoint list · back to top                  │
│  theme/⟳     │ TOASTS  aria-live stack                              │
└──────────────┴──────────────────────────────────────────────────────┘
```

- **Rail** (`aside.rail`): brand mark (shield SVG, lime `#c8f169` on dark
  `#0b100c` from the favicon palette), numbered nav `01–05` with a live
  findings count badge (`#navFindingCount`), a **health card**
  (`#healthPulse/#healthLabel/#healthDetail`, `role=status`, polls
  `GET /api/health`), the privacy note *"Offline-first. No CDN, no trackers.
  Your diff never leaves this host."*, theme toggle (`#themeToggle`,
  `aria-pressed`, dark default via `data-theme="dark"` +
  `color-scheme: dark light`) and refresh (`#refreshBtn`).
- **Topbar**: eyebrow "PATCH INTELLIGENCE · LOCAL", headline
  *"Don't merge **blind.**"*, lede, and session meta: API base
  (`#apiBaseLabel`, "same-origin"), local clock (`#clock`), and the
  `Ctrl+↵` review shortcut hint.
- **Backend-unreachable alert** (`#apiAlert`, `role=alert`, hidden by
  default): explains the failure, offers **Load demo data** (`#demoBtn`,
  clearly-labelled demo data — never passed off as real) or dismiss.
  This is the honest-degradation pattern: UI stays explorable, data is
  labelled.

### 5.3 Section-by-section UX contract

**01 Overview** (`#overview`) — "at a glance, then proof":
- KPI grid: hero **verdict** card (`#verdictWord`, `#verdictSub`, rotated
  `#verdictStamp` e.g. PENDING), **risk score** (`#riskValue/100`,
  `#riskMeter` with `role=meter` + aria values, `#riskBand`),
  **findings** count, **reviews · scans** count (from `/api/stats`).
- Three canvas charts: severity donut (`#severityChart` + legend),
  risk-by-category bars (`#categoryChart`), risk gauge (`#gaugeChart`),
  each with an empty-state caption and `role=img` aria-label.
- `<details>` **raw stats payload** (`#rawStats`) — exactly what
  `/api/stats` returned; no hidden transformation. Trust feature.

**02 Patch review** (`#review`) — the primary task surface:
- Tabbed input (`role=tablist`, proper `aria-selected/controls`, roving
  tabindex): **Diff** tab = editor with line-number gutter
  (`#lineNumbers`), textarea (`#diffInput`, spellcheck/autocomplete off,
  placeholder shows a risky SQL f-string example), live meta
  (`#diffMeta` lines/chars); **Scan path** tab = server-path form
  (`#scanForm/#scanPath`) that honestly states *"The path is resolved by
  the backend, not your browser"* plus quick-path chips (`.`, `./src`,
  `./examples`).
- Actions: **Review patch →** (primary, `Ctrl+↵`), **Run agents on diff**,
  **Insert risky sample**, **Load .diff/.patch** file picker, **Clear**.
- **Verdict brief** aside: verdict, human summary, top severity, confidence,
  files touched, duration, **next step** — "written for a human reviewer,
  not a log file" — plus Copy report (Markdown) / Download `.md`
  (disabled until a run exists). Run status is `aria-live=polite`.

**03 Findings** (`#findings`) — triage surface: search box
(`#findingSearch`, `/` shortcut), severity filter, sort
(severity/file/confidence), quick severity pills (`#sevPills`), ranked
findings list (`#findingsList`, aria-live), and an empty state
("Nothing flagged — yet."). Findings are expected to show severity, rule id,
title, `file:line`, message, fix, confidence, redacted snippet — i.e. the
`Finding.to_dict()` shape (§7.2). Snippets must be rendered as **text, never
HTML** (they contain attacker-controlled code; see §14.2 XSS rule for app.js).

**04 Agents** (`#agents`) — "Independent examiners over the same diff —
`POST /api/agents/run`": agent cards grid (`#agentsGrid`) + empty state
("The panel is waiting."). Each card: agent name/target, verdict, confidence,
evidence — mapping to `deep_agents_report` + `council_review` (§10).

**05 Models** (`#models`) — trainable-model management: **Train model**
(primary), **Reload models**, train status (aria-live), model cards grid
(`#modelsGrid`), empty state naming `GET /api/models`. Cards should show
model kind, version, trained-at, dataset size, and benchmark metrics
(P/R/F1/FPR) — never a bare "accuracy" (§13).

**Global**: skip-link, grain overlay (decorative, `aria-hidden`), toast stack
(`#toastStack`, `aria-live=polite`), footer listing all seven endpoints,
back-to-top. Keyboard: `Ctrl+↵` review, `/` focus search (implied by
placeholder), tabs arrow-key pattern to implement in app.js.

### 5.4 UX principles evident in the shell (keep them in app.js/CSS)

1. **Verdict first, evidence second, raw payload available** — KPIs → findings
   → raw JSON `<details>`.
2. **Honest states everywhere** — PENDING stamp, empty states that say what
   to do next, demo data labelled as demo, backend-down alert instead of a
   spinner forever.
3. **Plain language** — "Don't merge blind", "The panel is waiting",
   next-step guidance; rule ids/CWEs are present but not the headline.
4. **Accessibility is structural** — landmarks, skip link, labelled controls
   (`.sr-only` labels), live regions, meter/tab roles, focusable `<pre>`.
   CSS must preserve visible focus, contrast in both themes, and
   `prefers-reduced-motion` handling for the pulse/grain.
5. **Local-first privacy copy** matches the architecture (same-origin API,
   no CDN/trackers) — the claim must stay true: app.js must not load
   anything external.

### 5.5 Front-end implementation **[EXISTS]**

| File | Provides |
|---|---|
| `web/styles.css` | Rail+main layout, KPI/chart/panel/editor/findings/agent/model cards, dark+light themes via CSS variables + `[data-theme]`, severity colours, focus/hover states. No external assets. |
| `web/app.js` | `api()` fetch wrapper (AbortController timeout, JSON error handling); health/stats/models loading; review/scan/agents/train calls (§8.3); canvas donut/bar/gauge (theme-aware via `cssVar`, aria-labels updated with counts); findings normalisation + search/filter/sort/pills; editor line numbers + meta, risky-sample insert, `.diff` file load; verdict brief + copy/download Markdown report; agent/model card rendering; theme toggle + persistence; clock; toasts; **explicitly-labelled demo mode** (only on demand, DEMO stamp, also used on `file://`); keyboard: `Ctrl+↵` review, `/` search, tab arrow keys. All server strings pass through `esc()` before any `innerHTML` use — snippet XSS is treated as a real threat (§14.2). |
| `server.py` | Serves `web/` statically + `/api/*` JSON same-origin (§8.3, §14, §15). |

Front-end honesty details worth keeping: demo data is stamped DEMO in the
verdict card and brief; backend-down shows an alert instead of fake data;
the raw `/api/stats` payload is viewable verbatim.

## 6. Rules engine & catalog **[EXISTS]**

### 6.1 Inventory (verified by `--doctor` + import)

**132 line rules** = 17 hand-written in `rules.py` + 115 catalog tuples in
`catalog.py`, plus 2 structural checks (QUAL004/QUAL005) and 7 absence
checks (§6.4) that are not in the 132.

| Category | Count | Severity mix (all rules) |
|---|---:|---|
| security | 68 | critical 17 |
| compliance (India gov norms) | 38 | high 50 |
| phishing | 16 | medium 52 |
| correctness | 4 | low 11 |
| quality | 3 (+QUAL004/005) | info 2 |
| accessibility | 3 | |

Each rule: `rule_id, title, severity, category, compiled regex, message,
suggestion, extensions (empty = all), confidence (0.45–0.99), cwe,
reference`. Catalog tuples carry either a `CWE-…` id or an Indian-law
reference (DPDP Act 2023, Consumer E-Commerce Rules, RBI/SEBI/FSSAI/TRAI…);
`rules.py` routes it into `Finding.cwe` or `Finding.reference` accordingly.

### 6.2 Hand-written core rules (`rules.py`)

SEC001 hardcoded secret · SEC002 Python `eval/exec` · SEC002B JS
`eval/new Function` (regex `.exec()` deliberately not flagged) · SEC003 shell
injection · SEC004 unsafe deserialization (pickle/yaml.load/marshal) ·
SEC005 SQL string-building (execute-form **and** assignment/f-string form) ·
SEC006 MD5/SHA-1 · SEC007 XSS sinks (JS) · SEC008 TLS verify off · SEC009
insecure RNG (conf 0.65) · BUG001 bare/`except: pass` · BUG002 mutable
default · BUG003 `== None/True/False` · BUG004 possibly-unawaited call
(conf 0.5) · QUAL001 debug output · QUAL002 TODO/FIXME/XXX/HACK ·
QUAL003 line >160 chars.

### 6.3 Catalog families (`catalog.py`, 115 rules)

- **Secrets/credentials** (SEC010–013, 050, 062, 063): private keys,
  provider tokens (AWS/GitHub/Stripe/Slack/Google patterns), JWT literals,
  DB URLs with passwords, `.env`-style secret assignments, weak/default
  framework secrets, hardcoded crypto key/IV.
- **Injection/execution** (SEC018–026, 041, 056–059, 066, 067): path
  traversal, SSRF, XXE, zip-slip, unrestricted upload, open redirect, SSTI,
  NoSQL/LDAP injection, prototype pollution, mass assignment, argument
  injection, autoescape-off, sanitizer bypass, C buffer/format-string, ReDoS.
- **Auth/session/access** (SEC030–034, 039, 040, 042–044, 052, 061, 080):
  plaintext passwords, hardcoded admin, JWT alg-none/verify-off, cookie
  flags, CSRF off, OTP without expiry, non-constant-time compare, IDOR
  heuristic (conf 0.5), rate-limit/captcha disabled, admin-route heuristic
  (conf 0.45 — lowest in catalog), token in localStorage, unsigned webhook.
- **Transport/browser** (SEC014, 015, 035, 060, 070–074, 077): cleartext
  HTTP, permissive CORS, framing, postMessage `*`, `_blank` w/o noopener,
  mixed content, missing SRI, weak CSP, weak HSTS, cleartext ws/FTP/Telnet.
- **Crypto/logging/permissions/supply-chain/exposure** (SEC017, 028, 037,
  038, 045–049, 053–055): broken ciphers (word-boundary fixed after the
  2027-01-01 self-scan), sensitive logging, PII in URL, chmod 777,
  privileged containers, `curl|sh`, unpinned/insecure deps, GraphQL
  introspection, stack traces, directory listing, bind-all-interfaces.
- **Phishing/fraud** (PHISH001–020, 16 rules): punycode/typosquat/shortener/
  raw-IP/@-confusion URLs, urgency credential copy, OTP/PIN/CVV asks
  (critical), external/GET/HTTP password forms, hidden iframes, clipboard
  swap, APK/executable downloads, risky TLDs, QR-pay without payee, weak
  DMARC, fake virus alerts.
- **India gov norms** (GOV001–069, 38 compliance + 3 accessibility):
  DPDP consent/retention/sale/tracking, Aadhaar/PAN/card handling + RBI
  card-storage ban, e-commerce grievance/refund/total-price/MRP/dark
  patterns/fake reviews, SEBI guaranteed returns, RBI loan APR, FSSAI,
  GST/no-bill, Shop Act/trade licence, Legal Metrology, RERA, TRAI/WhatsApp
  spam, CCTV notice, WCAG alt/label/interaction.

Full per-rule detail lives in `catalog.py` itself and `SECURITY_COVERAGE.md`;
this report intentionally does not duplicate 115 regexes.

### 6.4 Absence (file-level) checks **[EXISTS]**

`_file_level_checks` fires on **missing** expected content in added
web/marketing lines (`.html/.jsx/.tsx/.js/.ts/.md/.py`), confidence 0.6:
commerce signals (checkout/UPI/Razorpay/Stripe…) without grievance
(GOV031), refund/return (GOV032), privacy (GOV051), terms (GOV033);
offline-store signals without address/PIN (GOV038) or licence marker
(GOV035); food + commerce without FSSAI (GOV036B, high). Honours
`disabled_rules`, `disabled_categories`, and `ignore_paths`. Limit: it sees
only added lines — a grievance footer in an untouched file still flags
(§16).

### 6.5 Redaction **[EXISTS]**

`rules.redact()` runs on every snippet before storage/rendering: secret
assignments → `"<redacted>"`, provider tokens → `<redacted>`, PAN →
`<redacted-pan>`, Aadhaar → `XXXX-XXXX-<last4>`, card numbers →
`<redacted-card>`; snippet truncated to 200 chars. `reasoning_tree`
re-redacts defensively. This is why reports are safe to paste into PRs.

### 6.6 Configuration **[EXISTS]**

`Config` (JSON via `--config`, strict: unknown keys raise `ValueError`):

| Key | Default | Effect |
|---|---|---|
| `disabled_rules` | `[]` | Rule ids to skip (incl. QUAL004/005, absence checks) |
| `disabled_categories` | `[]` | Whole categories off (e.g. `compliance`) |
| `ignore_paths` | `*.lock, package-lock.json, *.min.js, *.snap, *.diff, *.patch` | fnmatch on path **or** basename |
| `max_file_additions` | `800` | QUAL004 threshold |
| `require_tests` | `true` | QUAL005 on/off |
| `profile` | `india-online-offline` | Label only today (no behaviour switch yet) |
| `update_url` | `""` | Recorded only; updates still need explicit CLI flag |
| `auto_update` | `false` | Recorded only; nothing auto-downloads/executes, ever |

Shipped `.patchguard.json` is the self-scan profile (disables QUAL003,
ignores `catalog.py`/`rules.py`/tests/examples/docs) — without it, scanning
PatchGuard itself flags its own rule-definition strings (257 findings in the
2027-01-01 self-scan, almost all false positives; see SYSTEM_CHECK report).

---

## 7. Data model & output formats **[EXISTS]**

### 7.1 Core types (`models.py`)

```mermaid
classDiagram
    class Severity { critical|high|medium|low|info; rank 5..1; weight 40/25/10/3/1 }
    class DiffLine { kind: add|del|context; content; new_lineno; old_lineno }
    class FileDiff { path; old_path; is_new; is_deleted; is_binary; lines[]; additions; deletions; added_lines }
    class Finding { rule_id; title; severity; category; path; line; message; suggestion; snippet(redacted); confidence; source; cwe; reference }
    class ReviewResult { files[]; findings[]; risk_score 0..100; verdict; summary }
    FileDiff "1" *-- "*" DiffLine
    ReviewResult "1" *-- "*" FileDiff
    ReviewResult "1" *-- "*" Finding
    Finding --> Severity
```

`Finding.source` distinguishes provenance: `rule` (default), `llm`,
`semgrep`, `nuclei` — important when merging external/model findings.

### 7.2 JSON shape (`ReviewResult.to_dict()` — the API's core payload)

```json
{
  "verdict": "request_changes", "risk_score": 93,
  "summary": "2 file(s) changed (+8/-0). 4 finding(s); risk 93/100; verdict: request changes.",
  "files": [{"path": "app/auth.py", "additions": 6, "deletions": 0,
             "is_new": false, "is_deleted": false, "is_binary": false}],
  "findings": [{"rule_id": "SEC001", "title": "Hardcoded secret",
    "severity": "critical", "category": "security", "path": "app/auth.py",
    "line": 2, "message": "…", "suggestion": "…",
    "snippet": "API_KEY = \"<redacted>\"", "confidence": 0.9,
    "source": "rule", "cwe": "", "reference": ""}],
  "counts": {"critical": 2, "high": 0, "medium": 1, "low": 1, "info": 0}
}
```

Optional enrichments (CLI JSON mode): `posture` (always with
agents/council), `attack_chains`, `deep_agents`, `council` (§10–11).

### 7.3 Renderers (`report.py`, `github.py`)

| Format | Function | Notes |
|---|---|---|
| Markdown | `to_markdown` | PR-comment style: verdict/risk header, walkthrough table (file, +/−), findings with severity icons 🔴🟠🟡🔵⚪, fix, CWE/reference, redacted snippet block |
| JSON | `to_json` | `to_dict()` pretty-printed; the machine contract |
| SARIF 2.1.0 | `to_sarif` | GitHub code-scanning; severity→level map (critical/high=error, medium=warning, low/info=note). ⚠️ Driver version is hardcoded `"0.2.0"` — stale vs package 0.4.0 (§16) |
| GitHub payload | `pr_review_payload` | `{event: APPROVE/COMMENT/REQUEST_CHANGES, body: markdown, comments: [{path, line, side:"RIGHT", body}]}`; file-level findings stay in body; optional `commit_id`. **Dry-run only — posting is the caller's job** |

---

## 8. API reference

### 8.1 Python library API **[EXISTS]**

Public re-exports (`patchguard/__init__.py`): `Config`, `parse_diff`,
`review_diff`, `Finding`, `ReviewResult`, `Severity`, `__version__`.
Everything else is importable from its module (stable enough for the
proposed backend to wrap):

| Module.function | Signature (abridged) | Returns |
|---|---|---|
| `engine.review_diff` | `(diff_text, config=None, extra_findings=None)` | `ReviewResult` |
| `diff.parse_diff` | `(text)` | `list[FileDiff]` |
| `config.Config.load` | `(path \| None)` strict JSON | `Config` |
| `rules.run_rules` / `rules.redact` | `(files, config)` / `(content)` | `list[Finding]` / `str` |
| `report.to_markdown/to_json/to_sarif` | `(ReviewResult)` | `str` |
| `github.pr_review_payload` | `(ReviewResult, commit_id=None)` | `dict` |
| `llm.build_prompt` / `llm.parse_llm_findings` | `(diff, max_chars=60000)` / `(text, valid_paths)` | `dict` / `list[Finding]` |
| `advanced.verify_patch` | `(before_diff, after_diff, max_changed_lines=200)` | checks `dict` + verdict PASS/FAIL |
| `advanced.attack_chains` | `(findings)` | `list[dict]` |
| `advanced.PatchMemory` | `(path=None)`; `.remember/.recall` | JSON-backed fix memory |
| `advanced.semantic_hash` / `enclosing_context` / `regression_test` / `benchmark` / `doctor` | see §11 | — |
| `cyphex.scan_path` | `(root, config=None, max_files=2000)` | `ReviewResult` |
| `cyphex.deep_agents_report` / `council_review` / `posture_score` | `(ReviewResult)` | `dict` |
| `cyphex.oracle_decide` / `plan_hypotheses` / `mutate_payload` / `reasoning_tree` | see §10 | `dict`/`list` |
| `cyphex.Genome` | `.train(samples) .score(text) .decide(text, block_at=0.7)` | trainable model (§13) |
| `cyphex.benchmark_genome` / `coevolve` | `(normal, attacks)` / `(generations=5)` | metrics `dict` |
| `cyphex.autofix_text` | `(path, text)` | dry-run diff `dict` |
| `cyphex.ingest_semgrep` / `ingest_nuclei` | `(data)` / `(records)` | `list[Finding]` |
| `cyphex.rasp_snippet` / `sandbox_plan` / `network_inventory_analysis` / `watch_snapshot` / `watch_diff` | see §11 | — |
| `updates.check_updates` / `download_pack` | `(manifest_url, opener=None)` | explicit-online only |

### 8.2 CLI API **[EXISTS]** (`patchguard` console script / `python -m patchguard`)

| Flag | Meaning | Exit |
|---|---|---|
| `--diff PATH\|-` / `--repo PATH [--rev HEAD]` / stdin | Input source (mutually exclusive diff/repo) | — |
| `--config PATH` | JSON config (§6.6) | error if unknown keys |
| `--format markdown\|json\|sarif\|github` | Output format (default markdown) | — |
| `--fail-on SEVERITY` | CI gate threshold (default `high`) | 1 if any finding ≥ threshold |
| `--out PATH` | Write report to file | — |
| `--scan PATH` | Whole-tree SAST (JSON + posture) | same gate |
| `--agents` / `--council` / `--chains` | Enrich JSON with §10/§11 reports | same gate |
| `--verify-after DIFF` | Verify gate vs `--diff` before | 0 PASS / 1 FAIL |
| `--autofix FILE` | Dry-run template-fix diff (JSON) | 0 |
| `--genome-benchmark` / `--coevolve` | Genome metrics / co-evolution (JSON) | 0 |
| `--rasp js\|py` | Print RASP shield snippet | 0 |
| `--sandbox-plan PATH` | Framework + proposed Dockerfile (JSON) | 0 |
| `--doctor` | Offline health JSON | 0 |
| `--check-updates HTTPS_URL [--download-pack PATH]` | Explicit online manifest check / verified pack download | 0 / raises on non-HTTPS or hash mismatch |

### 8.3 HTTP API **[EXISTS — `server.py`]**

Stdlib `ThreadingHTTPServer`, binds `127.0.0.1:8000` by default
(`python3 -m patchguard.server [--host --port --web-root --scan-root
--max-body-mb]`; note: no `patchguard serve` CLI subcommand or console
script yet — §16.2). Seven routes, exactly the ones the console names.
`mlmodels`/`deepagents` are imported lazily per request with graceful
fallback to the genome/static panel if absent or broken, and their return
values are sanitised (`_sanitize`: secret-looking keys dropped, strings
redacted via `rules.redact`, paths reduced to basename, oversized
structures truncated) before leaving the process.

| Endpoint | Request | Response | Wraps |
|---|---|---|---|
| `GET /api/health` | — | `{ok, status, service, version, rules:132, agents:10, ml_available, deepagents_available, web_available, offline:true}` | `RULES`, `AGENTS`, module probes |
| `GET /api/stats` | — | rules by category/severity, agent names, model count, in-memory run counters (`reviews/scans/train/agents`), `total_findings`, `last_verdict`, `average_risk`, uptime, endpoint list | `_State` counters (in-memory; DB not wired, §9.4) |
| `POST /api/review` | `{diff, config?: {disabled_rules, require_tests, max_file_additions}}` (config validated/bounded) | `ReviewResult.to_dict()` + posture + `duration_ms` + Markdown report | `engine.review_diff` |
| `POST /api/scan` | `{path, max_files?: 1..2000}` | same + `path` (basename only) + `scanned_files`; absolute path scrubbed from summary | `cyphex.scan_path` behind scan-root allowlist (§14.2) |
| `POST /api/agents/run` | `{diff}` | review payload + `agents` cards, `hypotheses`, `deep_agents`, `council`, plus `deepagents_module` (planner/specialists/reasoning tree, §10.5), `mode` | `deep_agents_report` + `council_review` + `deepagents.run_agents` |
| `GET /api/models` | — | `{models: [genome fallback card + ML model cards], count, ml_available, trained}` | `mlmodels` status + genome benchmark state |
| `POST /api/train` | `{}` optional body | `{trained, mode: ml+genome\|genome-fallback, genome_benchmark, coevolution, ml:{metrics…}, metrics (headline), f1, message, duration_ms, models}`; 409 if already training (single-flight lock) | `mlmodels.train_all` + `benchmark_genome` + `coevolve(3)` |

Static serving: `web/` with traversal/dotfile blocking, SPA fallback for
extensionless HTML navigations, `index.html` no-cache / assets 1 h cache,
correct MIME types. Errors: `{error: {code, message}}`-style JSON with
proper status (400/403/404/405/409/413/500), never stack traces or
absolute paths. Recommended additions **[PROPOSED]**: `GET /api/runs`
history + feedback endpoint once the DB is wired (§9.4).

```mermaid
sequenceDiagram
    participant UI as web/app.js
    participant API as server.py
    participant Core as Python core
    UI->>API: GET /api/health · GET /api/stats · GET /api/models
    UI->>API: POST /api/review {diff}
    API->>Core: review_diff(diff, config)
    Core-->>API: ReviewResult (redacted findings)
    API-->>UI: verdict, risk, findings, posture, markdown
    UI->>API: POST /api/agents/run {diff}
    API->>Core: deep_agents_report + council + deepagents.run_agents
    API-->>UI: agent cards, hypotheses, council, reasoning tree
    UI->>API: POST /api/train {}
    API->>Core: mlmodels.train_all + genome benchmark/coevolve
    Core-->>API: metrics; weights → models/patchguard_ml.json
    API-->>UI: model cards + headline metrics (synthetic, labelled)
```

## 9. Database & persistence

### 9.1 Database layer **[EXISTS — `database.py`, 964 lines]**

Pure-stdlib `sqlite3`, fully offline, single file chosen by the caller
(`init_db(path)`). WAL journal, foreign keys ON, `busy_timeout=5000`,
`synchronous=NORMAL` — web server and CLI can share one file safely.
Schema versioned via `PRAGMA user_version` + ordered idempotent
`_MIGRATIONS` (currently v1); re-running `init_db` is a no-op upgrade.
**Every value is a bound parameter; SQL text is static** — scan titles,
paths and snippets cannot inject SQL (tested with injection strings).
Every API function takes `db` as an open connection *or* a path
(opened/migrated/closed per call); records may be dicts, kwargs, or
objects with matching attributes (`Finding`/`ReviewResult` work directly);
unknown keys are preserved in `metadata_json`/`details_json` where present.

### 9.2 Schema (v1, 7 tables + 15 indexes) **[EXISTS]**

```sql
scans         (id, source='cli', repo, ref, commit_sha, title,
               verdict CHECK approve|comment|request_changes,
               risk_score CHECK 0..100, files_count, additions, deletions,
               findings_count, summary, metadata_json, created_at)
findings      (id, scan_id FK→scans ON DELETE CASCADE, rule_id, title,
               severity CHECK critical|high|medium|low|info, category,
               path, line, message, suggestion, snippet, confidence 0..1,
               source='rule', cwe, reference, fingerprint,
               status='open', created_at)
agents_runs   (id, scan_id FK→scans ON DELETE SET NULL, agent_name, status,
               input_summary, output_summary, duration_ms, error,
               metadata_json, started_at, finished_at)
models        (id, name, version='1', kind, artifact_path, metrics_json,
               is_active 0|1, created_at, updated_at, UNIQUE(name,version))
training_runs (id, model_id FK→models ON DELETE SET NULL, model_name,
               model_version, kind, status, dataset, samples,
               params_json, metrics_json, artifact_path, error,
               started_at, finished_at)
audit_log     (id, actor='system', action, entity_type, entity_id,
               details_json, created_at)
patch_memory  (id, fingerprint UNIQUE, rule_id, path,
               decision CHECK seen|accepted|dismissed|false_positive|fixed,
               note, seen_count, first_seen_at, last_seen_at)
-- indexes: scans(created_at, verdict, repo), findings(scan_id, severity,
-- rule_id, fingerprint), agents_runs(scan_id, agent+started), models(active),
-- training_runs(model_id, started), audit(created, entity), patch_memory(rule)
```

```mermaid
erDiagram
    scans ||--o{ findings : "produces (cascade delete)"
    scans ||--o{ agents_runs : "reviewed by (set null)"
    models ||--o{ training_runs : "trained in (set null)"
    findings }o--|| patch_memory : "fingerprint → decision"
    audit_log }o--|| scans : "entity_type/entity_id (loose)"
```

API: `init_db/connect`, `record_scan` (atomic scan+findings, rolls back
together), `record_findings` (updates counter, unknown scan rejected),
`list_scans` (order/filter/paginate), `get_scan`, `list_findings`
(worst-severity first, filter by scan/severity), `stats` (aggregates),
`record_agent_run`, `register_model` (active-version switching),
`record_training` (upserts + links model), `list_models`,
`audit`/`list_audit`, `remember_patch` (dedupe by fingerprint, counts
sightings), `recall_patch`. Finding fingerprints are content hashes for
dedupe/feedback joins. This `patch_memory` table is the DB successor of
`advanced.PatchMemory` JSON — richer decisions
(seen/accepted/dismissed/false_positive/fixed = future training labels).

### 9.3 Other persistence **[EXISTS]**

Config JSON (read-only input), `models/patchguard_ml.json` (ensemble
weights + metrics, §13.3), `advanced.PatchMemory` optional JSON file,
`--out` report files, downloaded rule packs (verified, never executed),
browser `localStorage` theme preference only.

### 9.4 Integration gap + data rules **[PROPOSED wiring]**

Honest state: **`server.py` and `cli.py` do not call `database.py` yet**
(verified by import search). Server stats are in-memory counters (reset on
restart), training persists only the weights JSON, and run history/feedback
are not stored. Wiring plan: server opens `init_db(~/.patchguard/patchguard.db)`
(or `--db` flag), `record_scan` on review/scan/agents, `record_training` +
`register_model` on train, `stats()` backs `/api/stats`, new
`GET /api/runs` + `POST /api/feedback` (finding decision →
`patch_memory.decision`) for history and the training flywheel (§13.5).
Data rules for that wiring: never store raw diffs (hash + redacted
findings only — schema already has no raw-diff column), snippets only as
produced by `redact()`, DB file `0600` and git-ignored, retention pruning
for scans while keeping feedback/models.

## 10. Agents & DeepAgents **[EXISTS — static, deterministic]**

Honest framing first: these are **not LLM agents**. There is no model call,
no tool use against a live target, no autonomy loop. They are deterministic
specialist views over the findings the rules already produced, structured
as Observe → Think → Act so the reasoning is auditable and so a future
LLM-backed agent can slot into the same shapes. The UI copy ("Independent
examiners") matches this; nothing claims live exploitation.

### 10.1 The 10 specialists (`cyphex.AGENTS`)

| Agent | Targets | Rule ids watched |
|---|---|---|
| `sqli` | SQL injection | SEC005, SEC025 |
| `xss` | Cross-site scripting | SEC007, SEC058, SEC059, SEC073 |
| `cmdi` | Command injection | SEC002, SEC002B, SEC003, SEC047, SEC057 |
| `auth` | Auth bypass / privilege escalation | SEC030–034, 039, 040, 043, 044, 052, 061, 080 |
| `idor` | Insecure direct object reference | SEC041, SEC042 |
| `ssrf` | Server-side request forgery | SEC019, SEC023 |
| `ssti` | Template injection | SEC024 |
| `path` | Path traversal / archive slip | SEC018, SEC021, SEC022 |
| `xxe` | XML external entity | SEC020 |
| `business_logic` | Business-logic / fraud flaws | category-driven: all `compliance` + `phishing` findings |

`_agent_findings` routes findings to agents; `deep_agents_report(result)`
returns `{mode: "static-offline (no live target attacked)", hypotheses,
agents: [{agent, targets, findings, decisions}], dead_route_guard}`.
Agents with zero findings report empty — they never invent routes/findings.

### 10.2 Oracle + hypothesis planning

- **`oracle_decide(finding, evidence=None)`** — the Think step. Starts from
  rule confidence; `evidence.reachable=True` +0.1, `reachable=False` −0.4,
  `sanitised=True` −0.5 (clamped 0–1). Decision: ≥0.7 `confirmed`
  (apply fix + regression test + verify gate), ≥0.4 `adapt` (gather context
  and re-judge), else `abandoned` (record as accepted/false-positive with
  reason). Evidence is caller-supplied today; wiring it to real reachability
  analysis is roadmap (§17).
- **`plan_hypotheses(findings, limit=8)`** — ranked by
  `(-severity.rank, -confidence, path)`; each hypothesis states
  "*\<title\> at \<path:line\> is exploitable*" with test guidance
  "static: trace user input to this line; dynamic only in your own sandbox".
- **`mutate_payload(payload)`** — evasion variants (`/**/`, doubled quotes,
  upper-case, `%3C/%3E`) for testing **your own** detector (genome
  co-evolution uses it). Never sent anywhere.
- **`reasoning_tree(finding)`** — auditable 4-step tree per finding:
  evidence (re-redacted snippet) → risk → fix → verify.

### 10.3 Reviewer council (`council_review`)

Three deterministic reviewers vote only inside their categories —
`security` {security}, `correctness` {correctness, quality},
`compliance` {compliance, phishing, accessibility} — each voting
`request_changes` if it owns any high+ finding, `comment` if any finding,
else `approve`; council verdict = worst vote. The **fact-checker** first
drops findings whose path is not among the diff's files and reports
`{kept, dropped_invented}` — the same anti-hallucination guard as the LLM
validator, applied to any finding source. (For rule findings this normally
drops 0; it bites when LLM/external findings are merged.)

### 10.4 Agent workflow (end to end)

```mermaid
flowchart TD
    A[Diff or scan] --> B[132 rules → findings]
    B --> C{Route to 10 specialists}
    C --> D[Oracle per finding<br/>confirmed / adapt / abandoned]
    B --> E[Hypotheses top-8 ranked]
    B --> F[Council: 3 reviewers vote<br/>fact-checker drops invented]
    B --> G[Attack chains same-file]
    D --> H[Next defensive step:<br/>fix → regression test → verify gate]
    E --> H
    F --> I[Council verdict + posture]
    G --> I
    H --> J[Human applies fix]
    J --> K[verify_patch PASS/FAIL]
```

### 10.5 Planner deep-agent pipeline (`deepagents.py`) **[EXISTS]**

A second, richer agent system alongside §10.1's static panel — structured
multi-agent review, still no LLM/network, deterministic:

```mermaid
flowchart LR
    D[Diff] --> P[Planner plan()<br/>classify files + risk areas<br/>assign specialists]
    P --> S[10 specialists scan<br/>29 DA rules, safe-variant aware]
    S --> F[Fact-checker fact_check()<br/>evidence line exists?<br/>pattern re-matches? duplicate?]
    F --> C[Council council_vote()<br/>10 votes + tally + ML vote]
    C --> V[Verdict + risk + counts]
    F --> R[Reasoning tree<br/>planner→specialists→fact-check→council<br/>+ per-finding claim/evidence trees]
```

- **Planner** (`plan`): classifies each file (test/code/config-or-deps/docs),
  detects risk areas (auth, injection_or_execution, secrets, network) from
  paths + added content, assigns specialists per file, emits a strategy
  string ("deep review: …" vs "standard review").
- **Specialists** (`_specialists`, 29 rules `DA-*`): `security` (eval/exec,
  shell, deserialization, TLS-off), `secrets` (hardcoded secret, private
  key), `injection` (SQL formatting, DOM XSS, path traversal), `crypto`
  (weak hash, insecure random, plain HTTP), `auth_access` (3),
  `dependencies`/supply-chain (2), `performance` (3), `reliability` (3),
  `quality` (3), `testing_privacy` (3). Patterns are safe-variant aware
  (`shell=False`, `literal_eval`, `safe_load`, `verify=True`, parameterised
  SQL, environ secrets do not match). Each claim carries agent, rule id,
  severity, confidence, redacted evidence (own `redact`, ≤160 chars).
- **Fact-checker** (`fact_check`): a claim survives only if its path+line
  is a real added line **and** its pattern re-matches that exact line
  **and** it is not a duplicate claim; cross-agent duplicates on the same
  line/severity merge as `corroborated_by` (+0.03 confidence, capped 0.99).
  Rejected claims are returned with reasons — nothing silently vanishes.
  (One noise guard in `run_agents`: DA-PERF-01 loop heuristic kept only
  when a query/network call shares the file.)
- **Council** (`council_vote`): every specialist votes approve/comment/
  request_changes from its verified findings; a single verified
  critical/high with confidence ≥0.7 blocks regardless of tally, else
  ≥2 request-changes votes block, else any verified finding ⇒ comment.
  Optional **ML vote** (`_ml_vote`): if trained weights already exist on
  disk, the ensemble scores every added line (flagged ≥0.5, top 20) —
  it never trains inside a review.
- **Reasoning tree** (`reasoning_tree`/`tree_to_text`): planner →
  specialists → fact-checker (verified/rejected + reasons) → council →
  per-finding claim/evidence/proposed-by/counter-consideration trees.
- **Entry point** `run_agents(diff_text, use_ml=True)` → JSON dict
  `{verdict, risk_score, summary, plan, specialists, findings,
  rejected_findings, counts, council, reasoning_tree}`. On
  `examples/sample.diff`: 5 claims, 5 verified, 0 rejected, council
  request_changes (tally 5/3/2), risk 96/100. Exposed via
  `POST /api/agents/run` as `deepagents_module` (§8.3); no CLI flag yet.

Relationship of the two agent systems: `cyphex` agents (§10.1) re-view the
132-rule findings by vuln class; `deepagents` specialists run their own
29-rule scan with planner/fact-check/council. Overlap is intentional
defence-in-depth, but rule-id namespaces differ (SEC… vs DA-…) and the UI
shows both — unifying/deduping across systems is roadmap (§18).

---

## 11. Advanced layer (`advanced.py` + `cyphex.py` utilities) **[EXISTS]**

| Function | What it does | Key detail / limit |
|---|---|---|
| `verify_patch(before, after, max_changed_lines=200)` | Fix-verification gate | Compares non-quality `(rule_id, path)` sets; checks fixed/remaining/new, **no suppression comment added** (`nosec/noqa/patchguard: ignore/eslint-disable/semgrep: ignore`), blast radius ≤200 added lines, added Python parses (fragment-tolerant: only unbalanced parens fail). Returns risk/posture before/after + PASS/FAIL. |
| `PatchMemory` + `semantic_hash` | Remember verified fixes, recall by rule+hash | Hash = SHA-256[:16] of whitespace/comment-stripped, lower-cased, number-normalised snippet. `reuse` counter increments on recall. Optional JSON file persistence. |
| `attack_chains(findings)` | Same-file compound-risk narratives | ≥2 high+ findings in one file, or security+phishing in one file. (The `_CHAINS` constant with two named pairs is defined but currently unused by the function — §16.) |
| `enclosing_context(source, lineno, window=30)` | Vectorless context extraction | Finds enclosing `def/class/function/const…(` block by indentation + up to 8 imports from first 60 lines. Feeds humans/LLM prompts; no embeddings. |
| `regression_test(finding)` | Generates a pytest-style guard test | Asserts the (≤60-char) snippet no longer appears in the file. Simple string-absence test — a guardrail, not proof of fix. |
| `benchmark(cases)` | Rule-engine P/R/F1 | Cases = `(diff_text, expected_rule_ids)`; set-based TP/FP/FN over rule ids. |
| `doctor()` | Health/rules inventory | Python version, offline flags, 132 rules by category. |
| `autofix_text(path, text)` | Template auto-fix, dry-run | 10 substitutions (eval→`ast.literal_eval`, md5/sha1→sha256, `verify=False`→True, `shell=True`→False, innerHTML→textContent, `==None`→`is None`, yaml.load→safe_load, rejectUnauthorized). Returns unified diff; **never writes**. ⚠️ Semantic caution: `eval`→`literal_eval` and hash swaps change behaviour — human review is mandatory (§16). |
| `ingest_semgrep(data)` / `ingest_nuclei(records)` | External-result adapters | Map severity vocabularies onto `Severity`, truncate messages, tag `source`. Merge via `extra_findings`. |
| `rasp_snippet('js'\|'py')` | Generated request-shield text | Original regex shield (traversal/union-select/or-1=1/script/metadata-IP/`; rm`) as Express middleware or Python function. Generated text, not a daemon. |
| `sandbox_plan(root)` | Framework detect + proposed Dockerfile | node/python/unknown; non-root user, `--ignore-scripts`. **Plan only — builds/runs nothing.** |
| `network_inventory_analysis(inventory)` | Offline exposure review | Flags metadata addresses + risky open ports (SSH/Telnet/MySQL/Postgres/Redis/Mongo/RDP) from a supplied inventory. **No probing.** |
| `watch_snapshot` / `watch_diff` | File-state change detection | SHA-256[:16] per file; added/removed/changed sets. Building block for a watch/auto-heal loop (loop itself not built). |
| `posture_score(result)` | `100 − risk` + findings by category | Heuristic complement of risk; saturates with risk (§16). |

---

## 12. Optional LLM layer (`llm.py`) **[EXISTS — off by default, BYO provider]**

PatchGuard makes **no network call and needs no key**. The layer is a
prompt builder + a strict validator around a call the *caller* makes:

1. `build_prompt(diff_text, max_chars=60_000)` → `{system, user, truncated}`.
   System prompt demands JSON-only findings, added-lines only, no invented
   files/lines. (Truncation is a hard character cut and is flagged.)
2. Caller sends it to any provider (cloud or local) — caller's cost,
   caller's data decision. **Privacy note:** the diff leaves the host at
   this point; redaction is *not* applied to the prompt today, so callers
   handling secret-bearing diffs should redact first (§16 roadmap).
3. `parse_llm_findings(text, valid_paths)` validates: must be
   `{"findings": [...]}`; findings for paths not in the diff are **dropped**
   (hallucination guard); severity coerced (unknown → info); all strings
   length-capped (rule_id 32, title 200, message/suggestion 2000);
   line must be a positive int else `None`; confidence fixed 0.6,
   `source="llm"`.
4. Merge: `review_diff(diff, config, extra_findings=llm_findings)` —
   deterministic findings always run; LLM findings only add.

Multi-model note: nothing prevents running several providers/models through
step 2–3 and merging (dedupe by `(rule_id, path, line)`), with the council
fact-checker as a second guard. That orchestration is **[PROPOSED]** (§13.5),
not code today.

---

## 13. Trainable & multi-model system

### 13.1 What is trainable today **[EXISTS]**

**Behavioural genome** (`cyphex.Genome`) — an anomaly detector for
payload/request strings, in the spirit of "learn normal, block anomalies"
(Isolation-Forest idea, reimplemented as transparent z-scores so it stays
zero-dependency and deterministic):

- **Features** — `payload_features(text)` → 15 floats: length, Shannon
  entropy, special-char ratio, quote count, angle-bracket count, paren
  imbalance, `../` count, SQL-keyword hits, XSS-keyword hits, shell-operator
  hits, SSRF-target hits, `%` count, digit ratio, upper ratio, `=` count.
- **Train** — `Genome().train(normal_samples)` stores per-dimension mean
  (`statistics.fmean`) and population std (`pstdev`, floored to 1.0).
  ⚠️ Calling `train()` twice on one instance *appends* to means/stds
  instead of resetting — always train a fresh instance (§16).
- **Score** — mean absolute z-score blended with worst dimension
  (`0.6·mean + 0.4·max`, so one extreme attack signal blocks even if 14
  dimensions look normal), squashed by `1 − exp(−x/2)` into 0–1.
- **Decide** — `decide(text, block_at=0.7)` → `BLOCK`/`ALLOW`.
- **Benchmark** — `benchmark_genome(normal, attacks)` → TP/FP/FN/TN,
  precision/recall/F1/FPR at the 0.7 threshold.
- **Co-evolution** — `coevolve(generations=5)`: red team mutates blocked
  attacks (`mutate_payload`), blue team retrains each generation, block
  rate is *measured, not faked* (the code comments say exactly this).

Also trainable-adjacent today: `advanced.benchmark` (rule-engine P/R/F1 over
labelled diffs), `PatchMemory` (case-based memory of verified fixes), and
rule confidences (hand-set constants — calibration data could tune them).

### 13.2 Honest state of the numbers

`--genome-benchmark` reports **P/R/F1 = 1.0, FPR = 0** and `--coevolve`
reports block rate 1.0 across 5 generations (6→59 attacks). These are on
**6 built-in normal + 6 built-in attack strings** (`_NORMAL`/`_ATTACKS`) —
a smoke test that the mechanism works, **not** evidence of real-world
detection quality. The Models UI must label dataset size/provenance on
every metric card, and no marketing number should be derived from the
built-in set. Same for any future model: metrics without dataset note =
not displayed.

### 13.3 Trainable multi-model ensemble (`mlmodels.py`) **[EXISTS]**

Six models implemented from scratch (no numpy/sklearn), all pure stdlib,
all serialisable to JSON (`to_dict`/`from_dict`):

| Model | Implementation | Notes |
|---|---|---|
| `LogisticRegression` | Gradient descent, standardised features, 600 epochs, lr 0.3, L2 1e-3 | Interpretable baseline |
| `GaussianNaiveBayes` | Per-class Gaussian, var smoothing 1e-2 | Fast, strong on keyword features |
| `DecisionTree` | CART, Gini impurity, depth ≤7, min leaf 4 | Feature-subsampling capable |
| `RandomForestLite` | 25 bootstrap CART trees, depth ≤8 | Bagging + feature subsampling |
| `MLP` | One tanh hidden layer (12 units), backprop, 140 epochs | The neural net |
| `IsolationAnomaly` | Isolation-forest-lite, 60 trees, subsample 64, trained on safe lines only | Anomaly detector (genome's cousin) |

**Features** — `extract_features(line)` → 26 deterministic floats
(`FEATURE_NAMES`): length/entropy/digit/upper/quote/paren/special ratios,
longest literal, risk-keyword count, and binary idiom flags
(has_eval_exec, has_shell_exec, has_unsafe_deserialize, has_weak_hash,
has_insecure_flag, has_sql_execute, has_secret_literal, has_dom_sink,
has_user_input, **has_safe_api** — literal_eval/safe_load/sha256/secrets./
parameterised placeholders/bcrypt/escape… — has_string_building,
has_insecure_random, has_permissive_fs, has_plain_http, has_auth_bypass,
has_network_call, has_file_io). The safe-API feature is what lets models
learn "eval bad, literal_eval fine" instead of keyword-matching.

**Dataset** — `generate_dataset(seed=42, per_template=24)`: synthetic,
balanced, deterministic **1,440 code lines (720 vulnerable / 720 safe)** —
vulnerable vs safe variants of the same idioms from `_vuln_templates` /
`_safe_templates` with randomised variable names/secret values.
Stratified **60/20/20 train/validation/test** split (864/288/288).

**Training** — `train_all(seed=42, save=True)`: trains all six on train
split, **ensemble weights from validation F1** (`max(F1,0.05)²`, never
from test), reports per-model + ensemble metrics on held-out test,
saves JSON weights to `models/patchguard_ml.json`
(`format: patchguard-ml-v1`, feature names pinned — loading refuses a
mismatched feature set), caches the ensemble in-process.
`get_ensemble()` = memory → saved JSON → train fresh. `predict(line)` →
`{label: vulnerable|safe, probability, votes per model, weights}` —
soft-voting weighted ensemble, every vote visible.

**Saved-model metrics** (read from `models/patchguard_ml.json`, test
support 288): ensemble **F1 1.0**, random forest 1.0, MLP 1.0, logistic
0.9965, decision tree 0.9895, naive Bayes 0.9565, isolation anomaly
0.8276. ⚠️ **These measure fit to synthetic template idiom families, not
real-world accuracy** — the module docstring says so, the train API
message says "(synthetic data)", and §13.2's labelling rule applies:
never quote these as detection quality on real code. Their value today:
the full train→evaluate→save→load→predict→serve pipeline works end to
end, deterministically (same seed ⇒ same weights/metrics, tested).

```mermaid
flowchart LR
    G[generate_dataset<br/>1440 synthetic lines] --> F[extract_features<br/>26 dims]
    F --> S[Stratified split<br/>60/20/20]
    S --> T[Train 6 models<br/>LR · NB · DT · RF · MLP · Isolation]
    T --> W[Ensemble weights<br/>from validation F1]
    W --> E[Held-out test metrics<br/>P/R/F1/accuracy + confusion]
    E --> J[(models/patchguard_ml.json)]
    J --> P[predict line<br/>label + probability + votes]
    P --> A[Deep-agent ML vote §10.5<br/>Models UI cards §5.3]
```

### 13.4 Multi-model architecture (whole system)

"Multi-model" = an **ensemble of small, named, inspectable models**, not
one opaque model:

| Model | Kind | Input | Output | Status |
|---|---|---|---|---|
| M1 Rules engine | 132 regex rules + absence checks | Added lines | Findings + confidence | **[EXISTS]** |
| M2 Deep-agent specialists | 29 DA rules + planner/fact-check/council | Diff | Verified findings + votes | **[EXISTS]** |
| M3 ML ensemble | 6 trainable models, soft voting | Code line (26 features) | P(vulnerable) + per-model votes | **[EXISTS]** synthetic-trained |
| M4 Genome | 15-dim z-score anomaly | Payload/request string | Anomaly 0–1, BLOCK/ALLOW | **[EXISTS]** |
| M5 Council/oracle | Deterministic voters/judge | Findings + evidence | Verdicts, confirmed/adapt/abandoned | **[EXISTS]** |
| M6 Patch memory | Case-based (JSON + DB table) | Rule/fingerprint | Prior decision/fix | **[EXISTS]** |
| M7 BYO LLM(s) | Caller-run provider(s), validated | Diff prompt | Extra findings (`source=llm`) | Validator **[EXISTS]** |
| M8 FP classifier / calibrator | Train on human feedback labels | Finding features + `patch_memory` decisions | P(false positive), calibrated confidence | **[PROPOSED]** needs DB wiring + labels |
| M9 Calibrated risk model | Outcome-trained weighting | Findings + outcomes | Risk 0–100 | **[PROPOSED]** only with outcome data |

Ensemble policy: M1/M2 authoritative for detection; M3 advises (ML vote,
model cards) and never suppresses a rule finding; M4 guards runtime
payloads; M5 explains/prioritises; M6 remembers human decisions; M7 adds
judgement calls. Every output carries provenance (`source`, agent name,
model votes) so the UI can answer "which model said this, how sure, on
what data?"

### 13.5 Training pipeline: today + next **[EXISTS + PROPOSED]**

Today: console **Train model** → `POST /api/train` (single-flight, 409 if
busy) → `mlmodels.train_all` + genome benchmark + coevolve(3) → metrics +
model cards; weights to `models/patchguard_ml.json`. CLI/library:
`train_all()`, `--genome-benchmark`, `--coevolve`.

Next (the flywheel, in order): (1) wire DB (§9.4) so runs/findings/
training persist and `training_runs`/`models` tables register every
version with provenance; (2) collect human labels via finding feedback
(`patch_memory.decision`); (3) build a real labelled corpus (golden diffs
+ clean code) and retrain M3/M8 on it with time/repo-based splits, no
leakage, redaction before storage; (4) activation gate — candidate must
not regress vs active model on held-out data, human clicks activate,
rollback keeps prior version; (5) per-category metric slices in the
Models UI. Models advise and re-rank; suppression of criticals always
requires human label / verify gate.

## 14. Security architecture

### 14.1 Security properties of the existing core **[EXISTS]**

| Property | Mechanism |
|---|---|
| No network in review path | Only `updates.py` imports `urllib`; only reachable via explicit `--check-updates`. `doctor` asserts it. |
| No code execution of reviewed content | Regex/AST-parse only; `ast.parse` in verify gate never evaluates. Reviewed diffs are data. |
| No source mutation | Read-only git diff; autofix dry-run; scan read-only; GitHub payload dry-run. |
| Secret/PII redaction | `redact()` on every snippet (§6.5); sample diff secret never echoes. |
| Update integrity | HTTPS-only manifest + pack URLs, 1 MB fetch cap, 10 s timeout, SHA-256 must match or nothing is written; downloaded content never executed; applying a pack is a human step. |
| Config strictness | Unknown config keys rejected (typos can't silently disable safety). |
| Resource bounds | Scan: ≤2000 files, ≤512 KB/file, skip vendor/VCS dirs. Git diff: 60 s timeout. LLM prompt: 60k char cap. Verify: blast-radius cap. |
| Anti-hallucination | LLM + council drop findings for files not in the diff; agents report empty rather than invent. |
| No suppression cheating | Verify gate fails if a fix adds `nosec/noqa/…` instead of fixing. |
| Supply chain | Zero dependencies ⇒ no transitive-dependency risk; stdlib only. |

### 14.2 Console/backend security **[EXISTS in `server.py` + `app.js`]**

The console is the first network surface; controls implemented and tested
(`test_server.py`, 23 tests):

1. **Scan-path guard** — `/api/scan` resolves the target and requires it
   inside allowed roots (cwd + project root default; `--scan-root` /
   `PATCHGUARD_SCAN_ROOTS` to extend); credential material refused even
   inside roots (`.ssh/.aws/.gnupg/.azure/.kube` components, `id_rsa`/
   `.netrc`/`credentials` names, `.pem/.key/.p12/.pfx` suffixes);
   response echoes basename only, absolute path scrubbed from summary.
2. **XSS** — app.js escapes every server string (`esc()`) before
   `innerHTML`; server sends CSP (`default-src 'self'`, `object-src
   'none'`, `frame-ancestors 'none'`…), `X-Content-Type-Options: nosniff`,
   `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
   `Permissions-Policy` (camera/mic/geo/payment off), COOP/CORP same-origin.
   ⚠️ CSP still allows `'unsafe-inline'` script/style — tightening is
   roadmap (§18).
3. **CSRF / DNS-rebinding** — binds `127.0.0.1` by default, validates
   `Host` header, rejects cross-site POSTs (`Origin`/`Sec-Fetch-Site`),
   requires `application/json`, sends **no CORS headers**.
4. **DoS bounds** — 2 MiB body cap (413), scan caps (§11), single-flight
   training (409), threaded server with daemon threads.
5. **Information leakage** — errors never echo exceptions/stack traces/
   absolute paths; logs exclude query strings/bodies; optional-module
   output sanitised (secret keys dropped, redaction, basename paths).
6. **Static safety** — traversal and dotfiles blocked, SPA fallback only
   for extensionless HTML navigations.
7. **DB injection** — bound parameters only (§9.1), injection-string test.

Remaining **[PROPOSED]**: auth/TLS/rate-limit before any non-localhost
bind (§14.3 — currently a documented "keep it local" warning, not an
enforcement if `--host 0.0.0.0` is passed); per-session POST token as
defence-in-depth; CSP without `unsafe-inline`; LLM-prompt redaction
(§12); model/data-poisoning controls once feedback training lands
(§13.5 — human activation + regression gate).

### 14.3 Deployment security posture

Local-first single-user tool: `127.0.0.1` bind, same-origin API, no
telemetry, no external assets, DB `0600`. Anything beyond that is a
different product tier requiring the §14.2.4 controls first.

---

## 15. Deployment & operations

### 15.1 Today **[EXISTS]**

```bash
# No install (src layout):
PYTHONPATH=src python3 -m patchguard --diff examples/sample.diff
PYTHONPATH=src python3 -m patchguard --repo /path/to/repo --rev HEAD --fail-on high
# Or install:
pip install .            # provides `patchguard` console script
patchguard --scan /path/to/project --agents --council
patchguard --doctor
PYTHONPATH=src python3 -m unittest discover -s tests -v  # 103 tests
```

- **CI gate**: run `--repo . --format sarif --out patchguard.sarif` +
  `--fail-on high`; upload SARIF to GitHub code scanning; exit code blocks
  merge. GitHub payload mode lets a workflow post the review with its own
  token (PatchGuard itself holds no credentials).
- **Pre-commit / PR bot**: any runner that can produce a diff can call the
  CLI or `review_diff` library function; deterministic + millisecond-scale (core suite ~0.12 s; full 103-test suite ~30 s with ML training).
- **Rule-pack updates**: publish manifest + pack over HTTPS; users run
  `--check-updates` explicitly when online (§14.1). No auto-update, ever,
  by design (`auto_update` config is recorded but inert).

### 15.2 Console deployment **[EXISTS]**

```bash
PYTHONPATH=src python3 -m patchguard.server            # 127.0.0.1:8000
PYTHONPATH=src python3 -m patchguard.server --port 8765 --scan-root ~/code
# then open http://127.0.0.1:8000/
```

Stdlib `ThreadingHTTPServer`, no build step (vanilla JS/CSS/canvas),
serves `web/` + `/api/*` same-origin, trained weights in
`models/patchguard_ml.json`, optional DB file once wired (§9.4).
Container packaging, if wanted, should follow `sandbox_plan`'s own
advice: slim base, non-root user, read-only mounts for scanned repos,
localhost-only publishing. Gaps: no `patchguard serve` subcommand /
`patchguard-server` console script in `pyproject.toml` yet, and
`models/` + DB files are not yet in `.gitignore` (§16.2).

### 15.3 Provenance & licensing note

Cyphex-inspired features are **original implementations of publicly
described ideas**. `CYPHEX_COMPARISON.md` records the check (2027-01-01):
Cyphex_CLI's README claims MIT but no LICENSE file exists in that repo
(linked path 404s), so copying its code was not authorised — public code is
still copyrighted. `advanced.py`/`cyphex.py` headers repeat this. Keep
that discipline for any future borrowing: ideas yes, code only with a
verified licence, attribution in the module header.

---

## 16. Module & function reference **[EXISTS]** + known defects

### 16.1 Per-module reference

**`models.py`** — `Severity` (rank/weight), `DiffLine`, `FileDiff`
(additions/deletions/added_lines), `Finding.to_dict()`,
`ReviewResult.to_dict()` (verdict/risk/summary/files/findings/counts).

**`config.py`** — `Config` dataclass (§6.6), `Config.ignored(path)`
(fnmatch path or basename), `Config.load(path)` strict JSON loader.

**`diff.py`** — `_clean(path)` strips quotes + `a/`/`b/` prefixes;
`parse_diff(text)` tolerant parser (§4 step 2). Limits: quoted paths with
spaces, rename/copy headers, and `\ No newline` markers are handled
minimally; `diff --git` path split assumes no spaces in paths.

**`catalog.py`** — `CATALOG`: 115 tuples
`(id, title, severity, category, regex, message, fix, cwe_or_reference,
confidence)` (§6.3). Pure data, `# fmt: off`.

**`rules.py`** — `Rule` frozen dataclass; `_r(...)` constructor for the 17
core rules; catalog compiled in with CWE/reference routing; `redact()`;
`_is_comment`, `_prose_lines`, `_code_view` precision guards;
`CODE_VIEW_RULES`/`ALWAYS_RULES` sets; `run_rules(files, config)` main
loop + QUAL004/QUAL005; `_file_level_checks` absence checks (§6.4).

**`engine.py`** — `review_diff(diff_text, config, extra_findings)`:
parse → rules → merge extras → risk → verdict → summary (§4).

**`report.py`** — `to_markdown`, `to_json`, `to_sarif` (§7.3).

**`github.py`** — `pr_review_payload(result, commit_id)` dry-run (§7.3).

**`llm.py`** — `SYSTEM` prompt, `build_prompt`, `parse_llm_findings` (§12).

**`updates.py`** — `_fetch` (HTTPS-only, capped), `check_updates`,
`download_pack` (SHA-256 verify, never execute) (§14.1).

**`advanced.py`** — `semantic_hash`, `PatchMemory`, `verify_patch`,
`attack_chains`, `enclosing_context`, `regression_test`, `benchmark`,
`doctor` (§11).

**`cyphex.py`** — `AGENTS`, `_agent_findings`, `oracle_decide`,
`plan_hypotheses`, `mutate_payload`, `deep_agents_report`,
`payload_features`, `Genome`, `benchmark_genome`, `coevolve`,
`council_review`, `reasoning_tree`, `autofix_text`, `scan_path`,
`posture_score`, `ingest_semgrep`, `ingest_nuclei`, `rasp_snippet`,
`sandbox_plan`, `network_inventory_analysis`, `watch_snapshot`,
`watch_diff` (§10, §11, §13.1).

**`deepagents.py`** — `Specialist` (scan/applies_to), `_specialists`
(10 specialists, 29 DA rules), `plan`, `fact_check`, `_ml_vote`,
`council_vote`, `reasoning_tree`, `tree_to_text`, `run_agents`, own
`redact` (§10.5).

**`mlmodels.py`** — `extract_features` (26), `generate_dataset`,
`_split`, `_metrics`, 6 model classes, `Ensemble`
(votes/predict_proba/predict), `train_all`, `save_models`/`load_models`,
`get_ensemble`, `predict` (§13.3).

**`database.py`** — migrations, `init_db`, scan/finding/agent/model/
training/audit/patch-memory CRUD + `stats` (§9).

**`server.py`** — `_State` counters/locks, optional-module loading +
`_sanitize`, scan-target resolution, `_Handler` (host/CSRF/body guards,
7 API handlers, static serving), `make_server`/`serve`/`main` (§8.3).

**`cli.py`** — `_git_diff(repo, rev)`, `main(argv)` mode dispatch (§4.1,
§8.2). **`__init__.py`** public API; **`__main__.py`** entry point.
Note: CLI does not yet expose server/deepagents/mlmodels/database —
those are reached via `python -m patchguard.server`, the HTTP API, or
library imports (§16.2).

**`web/`** — console (§5). **`tests/`** — §17.1.
**`examples/sample.diff`** — risky sample (§4).
**`models/patchguard_ml.json`** — trained ensemble artifact (§13.3).

### 16.2 Known defects & warts (found by reading; fix list, not fixed here)

1. `report.to_sarif` hardcodes driver version `"0.2.0"` (package is 0.4.0).
2. `Genome.train()` appends to `means/stds` — retraining one instance
   corrupts dimensions; reset at train start.
3. `advanced._CHAINS` constant is unused; `attack_chains` uses generic
   same-file logic only (named chain pairs never emitted).
4. CLI: `--chains/--agents/--council` silently ignored unless
   `--format json`; `--scan` ignores `--format` entirely. Warn or honour.
5. `Config.profile`, `update_url`, `auto_update` are parsed but inert —
   either wire them (profile → rule subset) or document as reserved.
6. `llm.build_prompt` does not redact secrets from the diff before a
   caller sends it to a provider (§12 privacy note).
7. `autofix_text` substitutions are purely textual (e.g. `eval(` inside a
   string/comment would be rewritten; `eval`→`literal_eval` changes
   semantics). Dry-run + verify gate mitigate; AST-aware fixes are the
   proper upgrade.
8. `verify_patch` compares `(rule_id, path)` sets, so fixing one of two
   same-rule findings in a file still shows "remaining"; quality findings
   are excluded entirely. Line/fingerprint-level comparison would be
   stricter.
9. `scan_path` on a single file path walks nothing (`os.walk` on a file);
   relative-path computation assumes a directory root.
10. Risk/posture saturate: weights sum past 100 quickly on noisy scans
    (self-scan risk 100), so risk discriminates poorly at the top end —
    calibrated risk model is M9 (§13.4).
11. Absence checks see only added lines (§6.4) — false positives when the
    required copy exists in untouched files; whole-tree scan mitigates.
12. Regex rules have no cross-file/data-flow understanding (§19) — e.g.
    sanitised-then-used values can still flag; oracle `evidence` is the
    manual override path today.
13. **DB not wired**: `server.py`/`cli.py` never call `database.py`;
    stats/history reset on restart (§9.4).
14. **Two agent systems, two rule namespaces** (SEC… vs DA-…) with
    overlapping coverage and no cross-system dedupe (§10.5).
15. No `patchguard serve` subcommand/console script; `models/` weights
    and DB files not in `.gitignore`; CSP allows `'unsafe-inline'`.
16. ML ensemble trained only on synthetic templates; `get_ensemble()`
    silently trains fresh if weights are missing/corrupt (convenient,
    but a review-time surprise — deep-agent ML vote correctly refuses
    to train, §10.5).

---

## 17. Testing

### 17.1 Existing suite **[EXISTS]** — 103 tests, all passing

Stdlib `unittest`, no network; ~30 s wall (ML training in tests dominates;
core suite alone ~0.12 s).

| File / class | Tests | Covers |
|---|---:|---|
| `test_patchguard.py` — Diff/Rule/Report/Llm/Config | 23 | Parsing, line numbers, redaction, verdicts, added-lines-only, formats, hallucination guard, strict config |
| `test_patchguard.py` — ExpandedCatalog + FP regressions | 13 | Catalog uniqueness, cyber/phishing/gov, PII redaction, update guard; SEC028 boundary, prose/code-view, f-string SQL, JS eval |
| `test_patchguard.py` — Advanced + CyphexInspired | 8+ | Verify gate, patch memory, chains/benchmark/doctor, DeepAgents/oracle, genome/coevolve, council, autofix, scan/ingest/RASP/sandbox/network/watch, CLI modes |
| `test_database.py` — DatabaseTests | 17 | Tables/WAL/indexes/version, idempotent init, path+connection inputs, atomic scan+findings, dataclass inputs, rollback, invalid verdict/scan, list/filter/paginate, stats, **SQL-injection strings stored not executed**, cascade delete, agent runs, training upsert/link, active-model switching, audit, patch-memory dedupe |
| `test_ml_agents.py` — Dataset/TrainAll/DeepAgent | 18 | Balanced deterministic dataset, feature shape/signal, metrics for every model + ensemble, supervised strength, split reporting, JSON save/load round-trip, predict vuln vs safe, deterministic training; 10 specialists, planner, sample run, council tally, reasoning tree, **fact-checker rejects fabricated finding**, clean approve, garbage diff, added-lines-only, deterministic output |
| `test_server.py` — Health/Static/Review/Scan/TrainModelsAgents/Routing | 23 | Health, security headers + no CORS, stats shape/counters, index/assets, HEAD, traversal/dotfiles blocked, review redacts secret, clean approve, validation, bad JSON/content-type, cross-site POST rejected, scan dir/file/outside-root/missing/credential-material, models before/after train, agents run + validation, unknown API/method, body-size limit, bad Host rejected |

Run: `PYTHONPATH=src python3 -m unittest discover -s tests -v`. The
false-positive regression class is the institutional memory of the
2027-01-01 self-scan — every future FP fix should land there with a test.

### 17.2 Testing strategy for the full system **[PROPOSED additions]**

- **Golden corpus**: labelled diffs (vulnerable + clean, per rule family)
  feeding `advanced.benchmark`; track P/R/F1 per release; a rule change
  that drops F1 needs justification. Include real-world-style clean code
  to measure FP rate, not only planted vulns.
- **Property/fuzz**: random diff mutations → parser never crashes;
  redaction property — no secret-pattern string survives into any report
  format; determinism — same input twice, identical JSON.
- **API/UI tests** (extend existing): DB-wired history/feedback endpoints,
  hostile-snippet rendering in a real browser, keyboard/tab order, both
  themes, empty/demo/backend-down states, CSP without unsafe-inline.
- **UI tests**: render findings with hostile snippets (XSS payloads in
  code) and assert text-only rendering; keyboard/tab order; both themes;
  empty/demo/backend-down states.
- **Model gates**: genome/FP-classifier evaluated on held-out labelled
  sets (§13.3.5); built-in 6+6 set stays a smoke test only; threshold
  changes require benchmark evidence.
- **Self-scan in CI**: PatchGuard scans itself with `.patchguard.json`
  and must stay clean — dogfooding as a regression gate.

---

## 18. Roadmap **[PROPOSED, ordered]**

**Phase 1 — Wire what exists**: server/CLI → `database.py` (persist runs,
findings, training, models; `/api/stats` from DB; `GET /api/runs`,
`POST /api/feedback`); `patchguard serve` subcommand + console script;
`.gitignore` for `models/`/DB; README update for console/ML/agents/DB.

**Phase 2 — Fix the wart list** (§16.2): SARIF version, Genome retrain
reset, `_CHAINS` wiring or removal, CLI flag warnings, prompt redaction,
single-file scan, CSP tightening, cross-system agent dedupe (SEC vs DA).

**Phase 3 — Data flywheel**: golden labelled corpus (real vulnerable +
clean code) + per-release benchmark; feedback labels → calibrated
confidences (M8) and FP classifier; retrain ML ensemble on real data
with provenance + activation gate (§13.5); Models UI shows dataset note
on every metric.

**Phase 4 — Deeper analysis (still offline)**: Python AST/taint-ish rules,
enclosing-context in findings, oracle evidence from reachability,
unified agent rule registry.

**Phase 5 — Integrations**: GitHub Action (SARIF + payload posting with
caller token), pre-commit hook, Semgrep/Nuclei ingest CLI flags,
rule-pack publishing for `--check-updates`, real config profiles.

**Explicitly not on the roadmap** without a separate product decision:
live DAST/attack agents, sandbox execution, auto-applying fixes, hosted
multi-user SaaS, telemetry. The read-only/offline/deterministic core is
the identity of the tool.

## 19. Honest limits

1. **Regex, not understanding.** Rules match line patterns with prose/
   code-view guards. No cross-file data flow, no type inference, no
   reachability. False positives and false negatives both exist; every
   finding carries a confidence, and low-confidence heuristics (0.45–0.6)
   are labelled as such. The optional LLM layer and future AST work
   narrow, not eliminate, this gap.
2. **Diff scope.** Pre-existing issues in untouched lines are invisible by
   design; `--scan` covers whole trees but with the same regex limits and
   more noise (hence caps and the self-scan config).
3. **Absence checks are diff-local** (§6.4/§16.2.11) and compliance rules
   are **engineering prompts, not legal advice** — law changes; verify
   with a CA/lawyer; `--check-updates` exists precisely because norms move.
4. **Agents are static specialists**, council/oracle are deterministic
   heuristics, hypotheses are prioritised guesses — none of them prove
   exploitability. Dynamic confirmation belongs in the user's own sandbox.
5. **Model numbers are synthetic-data numbers**: genome 6+6 smoke set
   (§13.2), ML ensemble F1 1.0 on held-out *template* lines (§13.3).
   Real detection quality is unmeasured until trained/evaluated on real
   labelled code. Co-evolution mutates a tiny seed set.
6. **Risk/posture are heuristics** with saturating weights (§16.2.10),
   useful for triage ordering and CI gates, not actuarial risk.
7. **Auto-fix is textual** (§16.2.7); dry-run + human + verify gate are
   mandatory parts of the workflow, not optional ceremony.
8. **Integration gaps**: DB layer exists but server/CLI don't persist to
   it yet (§9.4); two agent systems overlap without dedupe (§10.5);
   ML metrics are synthetic-only (§13.3). The pieces are built and
   tested; the wiring and real data are the remaining work.
9. **Single-user, local-first.** No auth, multi-tenancy, or hosted mode;
   §14.2.4 controls are prerequisites, not afterthoughts, if that changes.
10. **Coverage is broad, not complete.** 132 rules across security/
    phishing/compliance/correctness/quality/accessibility will miss novel
    patterns and whole classes (e.g. business-logic flaws beyond copy
    signals, dependency CVEs — no vulnerability DB is consulted, by
    offline design).

---

## Appendix A — End-to-end workflow summary

```
Developer writes code
  → git diff / paste diff / scan path
  → PatchGuard core: parse → 132 rules (+absence) → redacted findings
  → risk + posture + verdict (approve / comment / request_changes)
  → [optional] DeepAgents hypotheses+oracle · council vote · attack chains
  → [optional] BYO-LLM findings (validated, hallucination-guarded)
  → Human triages (UI feedback = training labels)
  → Fix by hand or template autofix dry-run → human applies
  → Verify gate: finding gone, no suppression, blast radius, syntax
  → Regression test generated · verified fix → patch memory
  → CI gate (--fail-on) / SARIF to code scanning / GitHub review payload
  → Feedback + benchmarks → train/calibrate models → human activates
  → (explicit, online) rule-pack update check for new threats/norms
```

## Appendix B — Glossary

| Term | Meaning in PatchGuard |
|---|---|
| Finding | One rule/model observation: rule id, severity, category, path:line, message, fix, redacted snippet, confidence, source, CWE/reference |
| Risk score | `min(100, Σ severity weights)`; posture = `100 − risk` |
| Verdict | approve / comment / request_changes from worst severity |
| DeepAgent | Static specialist view over findings for one vuln class (§10) |
| Oracle | Deterministic confirmed/adapt/abandoned judge (§10.2) |
| Council | 3 category reviewers + fact-checker (§10.3) |
| Genome | Trainable 15-dim anomaly model for payloads (§13.1) |
| Verify gate | Proof a fix worked without suppression/overshoot (§11) |
| Patch memory | Case-based store of verified fixes by semantic hash (§11) |
| Absence check | Finding for *missing* expected content (§6.4) |
| Code view | String-blanked, comment-cut line used for code-pattern rules (§4) |

## Appendix C — Companion documents

`README.md` (user guide) · `SECURITY_COVERAGE.md` (coverage detail) ·
`CYPHEX_COMPARISON.md` (provenance/licence + comparison) ·
`SYSTEM_CHECK_2027-01-01.md` (self-scan + FP fix log) ·
`PATCHGUARD_REPORT.md` (earlier project report) · this file
(architecture/workflow for the full system, existing + contract + proposed).
