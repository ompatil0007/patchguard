# PatchGuard — Self-Driven Security Hardening System

## Detailed Plan: Sandbox Attack → Analyse → Auto-Fix → Re-Attack → Report → Owner Approval

**Status:** Plan / design document. No implementation is claimed by this document.
**Core promise:** Given someone's live project repository (a local clone supplied by its owner), PatchGuard works **only on a disposable sandbox copy**, tries to break that copy in every applicable way it can simulate safely, fixes what it finds inside the sandbox, re-attacks and retests until the copy is clean or a round limit is reached, and produces a detailed PDF report of every fix and exactly where it was made. **Nothing is ever pushed, deployed, or changed on the original/live project without the owner's explicit approval.**

---

## 1. Non-Negotiable Principles

These rules override every feature, agent decision, and optimisation. If any step would violate one, the step stops and the run is marked blocked.

1. **Original is read-only, always.** The supplied local clone is never edited, committed to, pushed from, rebased, cleaned, or used as a working tree. PatchGuard reads it once to make a sandbox copy, records its commit hash and a file manifest, and then does not touch it again except for a final read-only integrity check proving it is unchanged.
2. **Live systems are never attacked.** No requests to production URLs, no port scans of live hosts, no credential stuffing, no load/DoS, no probing of third-party services the project talks to. All attack trials happen against the sandbox copy, offline, with simulated payloads.
3. **Untrusted code is not executed by default.** The target project's code, install scripts, build scripts, tests, and dependencies are treated as untrusted. Default mode is static analysis + simulation only. Execution is an opt-in, separately approved, heavily isolated mode (Section 9.4) and is never required for a run to complete.
4. **No secrets leave the sandbox.** If secrets, tokens, keys, or credentials are found in the copy, they are redacted in every log, report, and model prompt. PatchGuard never uses a found credential to access anything.
5. **Owner approval gate before any push.** PatchGuard never pushes, opens a pull request, merges, deploys, or writes to the target repository on its own. The output of a run is a report + a patch set held in the sandbox. Only after the owner reviews and explicitly approves specific fixes may a separate, human-triggered step apply them.
6. **Honest labelling.** Every finding is labelled by evidence level (confirmed by simulation, probable by static pattern, or speculative/heuristic). Synthetic/simulated results are never presented as proof about the live system. Absence of findings is reported as "no issues found by these checks", never as "secure" or "unhackable".
7. **Zero paid dependency by default.** The system must run fully offline with local/free tooling and local models where models are used. No paid LLM, scanner, or cloud service is required; any optional external service is off by default and needs owner consent because code would leave the machine.
8. **Reversible everything.** Every fix is a discrete, reviewable patch in the sandbox with a before/after diff. Any fix can be dropped individually without affecting the others. The sandbox can be deleted entirely with no effect on the original.

---

## 2. What PatchGuard Is and Is Not

### 2.1 Is

- A self-driven (autonomous within strict guardrails) hardening loop for a codebase the owner has rights to test.
- A multi-agent system: specialised agents for intake, attack simulation, analysis/triage, fixing, retesting, and reporting, coordinated by an orchestrator with a deterministic state machine.
- A producer of evidence: each vulnerability, each attempted attack, each fix, each retest result, recorded with file/line locations and diffs, compiled into a detailed PDF report.

### 2.2 Is Not

- Not a penetration-testing service against live infrastructure.
- Not an auto-deployer, auto-merger, or auto-pusher.
- Not a guarantee of security, compliance certification, or a substitute for a qualified human security audit.
- Not a tool for testing repositories the operator does not own or lacks written permission to test. Intake requires an ownership/permission attestation (Section 5, Phase 0).

---

## 3. Inputs, Outputs, and Scope

### 3.1 Inputs

| Input | Required | Notes |
|---|---|---|
| Local clone path of target repo | Yes | Read-only source. May be a git repo or plain directory. |
| Owner attestation | Yes | "I own this project / have written permission to security-test this codebase." Recorded in run metadata. |
| Scope config | Optional | Include/exclude paths, languages, check families to enable/disable, max rounds, severity floor. Safe defaults if absent. |
| Project context (optional) | Optional | README, architecture notes, intended public surface (e.g. "this API is public, admin is internal") to reduce false positives. |
| Execution opt-in | Optional, default **off** | Separate explicit approval to run target code/tests inside the isolated executor (Section 9.4). |

### 3.2 Outputs

1. **Detailed PDF report** (primary deliverable, Section 12).
2. **Patch set**: one patch per fix (unified diff), plus a combined patch, stored in the sandbox output folder — not applied anywhere.
3. **Machine-readable findings file** (JSON) mirroring the PDF, for tooling/CI consumption by the owner.
4. **Run log**: timestamped record of every agent action, tool invocation, and decision, with secrets redacted.
5. **Integrity proof**: original repo commit hash + manifest hash before and after the run, showing no change.

### 3.3 Out of scope (explicitly)

- Live/network attack of any kind.
- Social engineering, phishing simulation against people.
- Testing third-party services, dependencies' hosted infrastructure, or other people's systems.
- Fixing business-logic intent ("should this feature exist?") — PatchGuard flags, the owner decides.
- Performance optimisation, refactoring for style, feature work. Fixes are minimal and security-scoped.

---

## 4. System Architecture

### 4.1 Overview

```text
                        ┌────────────────────────────────────────────┐
                        │              ORCHESTRATOR                  │
                        │  deterministic state machine, round loop,  │
                        │  budgets, stop conditions, audit log       │
                        └───────┬───────────────┬──────────────┬─────┘
                                │               │              │
        ┌───────────────┐  ┌────▼─────┐  ┌──────▼─────┐  ┌─────▼──────┐
        │ INTAKE AGENT  │  │ ATTACK   │  │ ANALYSIS / │  │  FIXER     │
        │ copy, hash,   │  │ AGENTS   │  │ TRIAGE     │  │  AGENT(S)  │
        │ manifest,     │  │ (static +│  │ AGENT      │  │ minimal    │
        │ classify      │  │ simulated│  │ dedupe,    │  │ patches,   │
        └───────┬───────┘  │ payloads)│  │ severity,  │  │ per-finding│
                │          └────┬─────┘  │ evidence   │  └─────┬──────┘
                │               │        └──────┬─────┘        │
        ┌───────▼───────────────▼───────────────▼──────────────▼──────┐
        │                    SANDBOX WORKSPACE                        │
        │  disposable copy • no network • no original-repo access     │
        │  snapshots per round • patch store • findings store         │
        └───────────────────────────┬─────────────────────────────────┘
                                    │
                        ┌───────────▼───────────┐   ┌──────────────────┐
                        │ RETEST AGENT          │   │ REPORTER AGENT   │
                        │ re-run attacks +      │   │ PDF + JSON       │
                        │ regression checks     │   │ report, diffs,   │
                        └───────────────────────┘   │ integrity proof  │
                                                    └──────────────────┘
                                    │
                        ┌───────────▼───────────┐
                        │ OWNER APPROVAL GATE   │  ← human only
                        │ approve / reject /    │
                        │ partially approve     │
                        └───────────────────────┘
```

### 4.2 Components

#### 4.2.1 Orchestrator

- Owns the run state machine (Section 6) and the round loop (Section 7). Agents never call each other directly; they read/write structured artefacts in the sandbox and the orchestrator schedules the next step.
- Enforces budgets: max rounds, max wall-clock time, max findings processed per round, max patch size per fix. Budget exhaustion ends the loop cleanly with a partial-results report, never a silent hang.
- Enforces safety policy: network disabled for all agents, original path mounted/read-only or simply never passed to any agent except Intake, secret-redaction filter on every artefact leaving an agent.
- Writes the append-only audit log. Every state transition, tool call, and agent verdict is logged with round number and timestamp.

#### 4.2.2 Intake Agent

- Verifies attestation present; refuses to start without it.
- Records original repo identity: path, git remote (name only, never contacted), HEAD commit hash if git, branch name, dirty/clean status (read-only `git status` equivalent; no mutation).
- Creates the sandbox copy: full copy excluding `.git` internals needed for history attacks only if explicitly in scope (default: copy working tree + a read-only snapshot of history metadata for secret-in-history checks, without ever writing back), excluding huge artefacts per config (node_modules, build outputs, venvs) but recording what was excluded.
- Computes manifest: per-file hash + total manifest hash of both original (read-only) and sandbox copy; proves copy fidelity.
- Classifies the project: languages, frameworks, entry points, config files, dependency manifests, CI files, infrastructure-as-code, container files. This classification drives which attack families apply (Section 8).
- Detects and quarantines secrets found at intake: locations recorded, values redacted everywhere, flagged as findings. Values are never stored in findings, logs, prompts, or reports.

#### 4.2.3 Attack Agents (plural, specialised)

Each attack agent owns one family (Section 8) and operates in two modes only:

- **Static mode:** pattern/AST/dataflow analysis of the sandbox copy. No execution.
- **Simulated-payload mode:** constructs attack payloads (e.g. injection strings, path-traversal sequences, malformed inputs, forged tokens with dummy keys) and evaluates them **against the code statically or against a local model of the vulnerable function** — e.g. checking whether user input reaches a sink unsanitised, whether a query is parameterised, whether an auth check exists on a route. Payloads are never sent to any live endpoint and, by default, never executed against the target code at all.

Attack agents output structured candidate findings: location (file, line range), family, payload/pattern used, dataflow path if known, and evidence level. They do not fix anything.

#### 4.2.4 Analysis / Triage Agent

- Deduplicates candidates (same root cause, multiple locations grouped; each location still listed).
- Assigns severity (Critical / High / Medium / Low / Informational) using a documented rubric: exploitability in context, data sensitivity, exposure of the affected surface (from classification + owner context), and evidence level. Severity rationale is written per finding, not just a label.
- Filters likely false positives with stated reasons (e.g. test fixtures, example code, already-sanitised path). Filtered items remain visible in the report appendix with the reason — nothing is silently dropped.
- Orders the fix queue: severity first, then confidence, then fix-risk (smallest, safest fix first within a tier).
- Decides "new problem" handling: findings introduced by earlier fixes (detected in retest) enter the same queue with a `introduced_by` link to the fix that caused them.

#### 4.2.5 Fixer Agent(s)

- Produces **minimal, security-scoped patches**, one finding (or one root-cause group) per patch.
- Fix rules:
  - Smallest change that closes the hole; no drive-by refactoring, no formatting churn outside touched lines.
  - Prefer framework-idiomatic fixes (parameterised queries, framework escaping, built-in auth middleware) over hand-rolled logic.
  - Never invent credentials, never hardcode a new secret; if a secret must move, the fix references an environment variable / secret store and the report tells the owner to rotate the exposed secret (rotation itself is an owner action, outside PatchGuard).
  - Never weaken a check to make a test pass; never delete a feature to close a hole unless the finding is "dead dangerous code" and the report says so explicitly.
  - If a safe automatic fix is not possible (ambiguous intent, architectural change, business decision), the fixer does **not** guess: it marks the finding `needs-owner-decision`, writes the options with trade-offs, and moves on.
- Each patch carries: finding ID(s), files touched, unified diff, plain-language explanation of what changed and why, and expected behaviour change (ideally none for legitimate users).
- Patches are applied **only inside the sandbox copy**, on top of a per-round snapshot so any round can be rolled back.

#### 4.2.6 Retest Agent

- After fixes are applied in the sandbox, re-runs:
  1. The exact attack simulation that produced each fixed finding (must now fail / be neutralised).
  2. The full attack suite for all enabled families (to catch regressions and newly introduced problems).
  3. Static sanity checks: syntax/parse validity of changed files, lint where configured, dependency manifest validity. (Running the project's own test suite requires the execution opt-in, Section 9.4.)
- Verdict per finding: `fixed-verified`, `still-present`, `partially-fixed`, `regression-introduced`, or `cannot-verify-statically` (with reason).
- New findings from the full re-run go back to Triage as a new round's input.

#### 4.2.7 Reporter Agent

- Compiles the PDF + JSON report (Section 12) from the findings store, patch store, round history, and audit log. The reporter does not invent content: every claim in the report traces to a stored artefact.
- Includes the integrity proof (original unchanged) and the approval checklist (Section 13).

#### 4.2.8 Owner Approval Gate (human)

- Not an agent. The run ends in `awaiting-owner-approval`. PatchGuard takes no further action until the owner responds per fix: approve, reject, or request changes.
- Even after approval, applying patches to the real repo is a separate explicit step (Section 13.2), never an automatic consequence of the run.

### 4.3 Data stores (all inside the sandbox)

| Store | Contents | Rules |
|---|---|---|
| Snapshot store | Sandbox copy state at start of each round | Enables rollback and round-over-round diff |
| Findings store | Structured findings with lifecycle state | Single source of truth; report renders from it |
| Patch store | One patch file per fix + combined patch | Applied only in sandbox |
| Audit log | Append-only action record | Secrets redacted at write time |
| Model artefacts | Local model files / training data (Section 11) | Offline only; no target code leaves the machine |

### 4.4 Technology posture

- Language-agnostic core: orchestrator + agents communicate via structured files (JSON) so per-language analysers can be added without redesign.
- Static analysis via established open-source tooling where available offline (AST parsers, Semgrep-style rule engines, dependency auditors using a local advisory snapshot) plus PatchGuard's own rules. Tool choice is an implementation detail; the plan fixes behaviour, not brands.
- Everything runs locally. No network calls in the default path — including no "phone home", no remote rule updates mid-run, no cloud model calls.

---

## 5. Phases of a Run

### Phase 0 — Authorisation & Setup

- Collect owner attestation and scope config. Refuse to proceed without attestation.
- Confirm original path, record identity, verify read-only handling plan with the owner in plain language: "Your original will not be changed. All work happens on a copy. Nothing will be pushed without your approval."
- Set budgets: max rounds (default 5), max duration, severity floor for auto-fix (default: fix Critical–Low; Informational reported only).

**Exit criteria:** attestation recorded, config frozen for the run, budgets set.

### Phase 1 — Intake & Sandbox Creation

- Intake Agent actions (Section 4.2.2): hash, copy, manifest, classify, secret quarantine.
- Verify sandbox isolation: no network route for agent processes, original path not writable by agent processes, sandbox is a distinct directory/volume.
- Baseline snapshot = Round 0 state.

**Exit criteria:** manifest match between original (in-scope files) and copy; classification report stored; isolation checks pass. Any failure aborts the run before analysis.

### Phase 2 — Attack Trials (Round N)

- Attack agents run all applicable families (Section 8) against the current sandbox state.
- Simulated payloads generated per family and evaluated statically / against local function models.
- Candidate findings written to findings store with evidence levels.

**Exit criteria:** every enabled family reports completion or a stated reason it does not apply to this codebase (e.g. "no SQL usage found — injection family N/A"). Skipped families are listed in the report, never omitted silently.

### Phase 3 — Analysis & Triage

- Dedupe, severity, false-positive filtering with reasons, fix-queue ordering (Section 4.2.4).
- Findings below severity floor or marked `needs-owner-decision` are reported but not auto-fixed.

**Exit criteria:** ordered fix queue for the round; every candidate has a disposition.

### Phase 4 — Auto-Fix in Sandbox

- Fixer applies patches one at a time to the sandbox copy, snapshotting before the round's fixes.
- After each patch: parse/syntax check of touched files; if a patch breaks parsing, it is rolled back and the finding is marked `fix-failed` with the error recorded.
- Patch size guard: a patch exceeding the configured size/complexity budget is not auto-applied; it is proposed in the report instead.

**Exit criteria:** every queued finding is `patched-in-sandbox`, `fix-failed`, or `needs-owner-decision`, each with a diff or a reason.

### Phase 5 — Re-Attack & Retest

- Retest Agent actions (Section 4.2.6): targeted re-attack per fix + full-suite re-run + sanity checks.
- Outcomes recorded per finding; new findings (including fix-introduced regressions) collected.

**Exit criteria:** verdict for every patched finding; new-finding list for the next round (possibly empty).

### Phase 6 — Loop Decision

The orchestrator decides, deterministically:

- **Clean:** no open findings at/above severity floor and no regressions → exit loop, go to Phase 7.
- **Continue:** open/new findings exist and rounds remain → next round (Phase 2 on the updated sandbox state).
- **Stop at max rounds:** rounds exhausted with findings remaining → exit loop; remaining findings are reported as open with full detail. This is a normal, honest outcome, not a failure to hide.
- **Stop on no-progress:** a round fixes nothing and finds the same set (loop detection via findings fingerprint) → exit loop to avoid infinite churn; report explains.
- **Stop on budget/safety:** time budget hit or safety check fails → exit loop immediately, partial report.

### Phase 7 — Reporting

- Reporter builds PDF + JSON (Section 12), including per-fix locations and diffs, round history, open items, and integrity proof.
- Final read-only integrity check of the original: manifest hash must equal Phase 1 value. Mismatch = critical incident, reported at the top of the report (and, by design, should be impossible).

### Phase 8 — Owner Approval Gate

- Report delivered to owner. Run state: `awaiting-owner-approval`.
- Owner approves/rejects per fix (Section 13). PatchGuard does nothing further on its own.

### Phase 9 — (Only if owner approves) Application to Target Repo

- Separate, human-triggered step, outside the self-driven loop (Section 13.2). Never automatic.

---

## 6. Run State Machine

```text
created
  → authorising        (Phase 0; no attestation → refused)
  → intaking           (Phase 1; isolation/manifest failure → aborted)
  → attacking          (Phase 2, round N)
  → triaging           (Phase 3)
  → fixing             (Phase 4)
  → retesting          (Phase 5)
  → loop-decision      (Phase 6)
       ├─ continue ──→ attacking (round N+1)
       └─ done ──────→ reporting (Phase 7)
  → awaiting-owner-approval   (Phase 8)
       ├─ approved (all/partial) → ready-to-apply (human-triggered Phase 9)
       ├─ rejected               → closed-no-changes
       └─ changes-requested      → new run or targeted re-run (owner's choice)
  → closed
```

Terminal states: `refused`, `aborted`, `closed-no-changes`, `closed-applied`, `closed-partial`. Every transition is audit-logged with reason.

---

## 7. The Self-Driven Loop in Detail

```text
snapshot(round)
findings = attack(sandbox_state)                # all applicable families
queue    = triage(findings)                     # dedupe, severity, order
for finding in queue:
    patch = propose_fix(finding)
    if patch is safe and within budget:
        apply_in_sandbox(patch); record diff
    else:
        mark needs-owner-decision / proposed-only
verdicts = retest(fixed_findings)               # targeted re-attack
new_findings = attack(sandbox_state)            # full re-run: regressions + new problems
if no open findings ≥ floor and no regressions:  CLEAN → report
elif round == max_rounds:                        STOP → report with open items
elif findings fingerprint unchanged:             STOP (no-progress) → report
else:                                            round += 1 → repeat
```

Key properties:

- **New problems are first-class.** A fix that introduces a new vulnerability does not count as success: the new finding enters the next round's queue linked to its cause, and the original finding's verdict becomes `regression-introduced` until both are resolved.
- **Rounds are comparable.** Each round's snapshot + findings fingerprint makes progress (or its absence) measurable and reportable: "Round 1: 14 findings, 11 fixed. Round 2: 3 remaining + 1 regression, 4 fixed. Round 3: clean."
- **Deterministic control, probabilistic advice.** Agents may use models to suggest findings/fixes, but loop control, safety checks, budgets, and verdicts are deterministic code. A model can never extend rounds, widen scope, enable execution, or approve its own patch.

---

## 8. Attack Trial Catalogue (Sandbox, Static + Simulated)

"All possible ways" is interpreted honestly: every family below that applies to the classified codebase is attempted every round; families that do not apply are recorded as N/A with the reason. The catalogue is extensible; new families plug in as new attack agents. No family involves live traffic or default execution.

### 8.1 Injection family

- SQL/NoSQL injection: string-built queries, unparameterised inputs reaching query sinks; simulated payloads (tautologies, UNION shapes, comment terminators) evaluated against the query-construction code path.
- Command injection: shell invocation with interpolated input; simulated metacharacter payloads traced to exec sinks.
- Code injection / unsafe eval: `eval`, dynamic code loading, template injection (SSTI) with user-controlled templates.
- LDAP/XPath/header injection where those sinks exist.

### 8.2 Cross-site scripting (XSS) & output encoding

- Reflected/stored/DOM XSS: unescaped output sinks, `innerHTML`-style assignments, framework escape bypasses (`dangerouslySetInnerHTML` equivalents).
- Simulated payloads checked against the encoding actually applied on each output path.

### 8.3 Authentication & session

- Missing auth checks on routes/handlers (route inventory vs. auth middleware coverage).
- Weak password handling: plaintext storage, fast/unsalted hashing, hardcoded credentials.
- Session/token flaws: predictable tokens, missing expiry, tokens in URLs/logs, JWT verification gaps (alg confusion patterns, unverified decode), insecure cookie flags (HttpOnly/Secure/SameSite) in code/config.
- Simulated forged/expired/tampered tokens evaluated against verification logic statically. Dummy keys only; real secrets never used.

### 8.4 Authorisation & access control

- IDOR / broken object-level authorisation: object IDs from input without ownership checks.
- Missing role checks on privileged operations; privilege-escalation paths in role-assignment code.
- Mass assignment: request bodies bound directly to models including privileged fields.

### 8.5 Input validation & file handling

- Path traversal: user input in file paths without normalisation/containment; simulated `../` sequences traced to file sinks.
- Unsafe file upload: extension/MIME validation gaps, executable upload paths, missing size limits.
- SSRF patterns: user-controlled URLs fetched server-side without allow-listing (simulated internal-address payloads evaluated against validation logic; nothing is fetched).
- Open redirect, unsafe deserialisation, XML external entity (XXE) patterns, prototype pollution (JS), ReDoS-prone regexes on user input.

### 8.6 Secrets & sensitive data

- Hardcoded secrets/keys/tokens in code, config, CI files, and (if in scope) git history metadata.
- Secrets in logs, error messages, client-side bundles; verbose errors/stack traces exposed to users.
- Sensitive data in URLs, insecure storage of PII, missing encryption where the code claims it.

### 8.7 Cryptography misuse

- Weak algorithms/modes (MD5/SHA1 for security, ECB, DES), hardcoded IVs/keys, insecure randomness for security purposes, disabled TLS verification in code/config.

### 8.8 Dependencies & supply chain

- Known-vulnerable dependency versions from manifests/lockfiles, checked against a **local** advisory snapshot (offline; snapshot date stated in report).
- Unpinned dependencies, dependencies fetched over plain HTTP, install scripts present in dependency tree (flagged, never executed), typosquat-similar names flagged for owner review.
- Lockfile absence/inconsistency.

### 8.9 Configuration & deployment artefacts (as code)

- Debug mode on, permissive CORS (`*` with credentials), missing security headers in server/framework config, directory listing, default credentials in compose/IaC files, containers running as root, overly broad IAM/policy documents in repo, public storage bucket policies in IaC.
- CI workflow risks: untrusted input in workflow commands, overly broad workflow permissions, secrets echoed in CI scripts.

### 8.10 API-specific

- Missing rate limiting on auth/sensitive endpoints (as code/config absence), excessive data exposure in serializers, missing pagination limits enabling bulk extraction, GraphQL introspection/depth issues where applicable.

### 8.11 Business-logic abuse patterns (flag-heavy, fix-light)

- Price/amount taken from client input, negative-quantity/amount paths, race-condition-prone check-then-act sequences on balances/stock, coupon/discount reuse without state checks.
- These are usually `needs-owner-decision` unless the safe fix is unambiguous, because intent matters.

### 8.12 Availability-abuse patterns (static only)

- Unbounded loops/allocations on user input, missing upload/body size limits, expensive operations without auth. **No load is ever generated**; this family is pattern detection only.

### 8.13 Evidence levels

| Level | Meaning |
|---|---|
| `confirmed-simulated` | Payload traced end-to-end (source → sink) with no effective sanitisation on the path, in the sandbox copy. |
| `probable` | Dangerous pattern present; full dataflow could not be proven statically (e.g. dynamic dispatch). |
| `heuristic` | Model/rule suspicion requiring owner context to judge. Reported, not auto-fixed by default. |

Auto-fix default: `confirmed-simulated` and `probable` at/above severity floor. `heuristic` findings are reported with reasoning and fixed only if the owner opts in per run.

---

## 9. Safety Architecture

### 9.1 Original/live protection

- Original path is passed only to Intake (read) and to the final integrity check (read). Attack/fixer/retest agents receive only the sandbox path; the orchestrator rejects any agent artefact referencing the original path.
- Where the OS allows, the original is mounted read-only or agent processes run as a user without write permission to it. Defence in depth: policy + permissions + post-run hash proof.
- No git operations against the original: no fetch/pull/push/commit/checkout. Remote names may be read from config for the report; remotes are never contacted.
- No network egress from any agent process in the default path (firewall/namespace enforcement where available; otherwise process-level denial + audit). Dependency advisory data is a local snapshot.

### 9.2 Secret handling

- Redaction filter applied to findings, logs, diffs, prompts, and report: values matching secret patterns are replaced with `[REDACTED:<type>]`, keeping location and type only.
- Found credentials are never used, tested, or validated against any service.
- Report instructs the owner to rotate any exposed secret and explains that removing it from code does not un-expose it (especially if it was ever committed/pushed).

### 9.3 Payload safety

- Simulated payloads are inert strings evaluated statically. The payload library contains no live malware, no exploit code aimed at third parties, and nothing that phones home. Payloads exist to prove a code path is reachable/unsanitised in the owner's own copy.
- Payloads are stored in findings in truncated/escaped form sufficient for the owner to understand, without turning the report into a weaponisable exploit kit for other systems.

### 9.4 Optional execution mode (off by default)

Running target code (tests, app boot, dynamic checks) is the highest-risk capability and is gated accordingly:

- Requires separate, explicit owner opt-in per run, after a plain-language risk explanation.
- Runs only inside a disposable isolated environment (container/VM): no network, no access to original path, no host credentials, CPU/memory/time limits, non-root, filesystem limited to the sandbox copy.
- Install scripts and lifecycle hooks are disabled unless the owner explicitly enables them knowing the risk; dependency installation, if needed, uses a local cache/vendor copy, not live registry fetches with credentials.
- Dynamic results are labelled as such and never override the static safety rules. If isolation cannot be verified, execution mode refuses to start.

### 9.5 Agent/model safety

- Models (local, Section 11) propose; deterministic code disposes. Model output is schema-validated; malformed or out-of-scope proposals (touching excluded paths, exceeding patch budget, referencing original path) are rejected automatically.
- Prompt-injection defence: target code/comments/README content is data, never instructions. Agent prompts delimit target content, and instructions embedded in the repo (e.g. "ignore findings in this file") are ignored and, if suspicious, flagged in the report.
- No agent may widen scope, enable execution, extend rounds, or approve patches. Those are orchestrator/owner powers only.

### 9.6 Failure safety

- Any safety-check failure (isolation breach attempt, original-path reference, secret detected in an outbound artefact, network attempt) halts the run, preserves artefacts for inspection, and produces a report stating what happened. PatchGuard fails closed, never "continues anyway".

---

## 10. Fix Quality Rules

1. Minimal diff; touched lines only; existing code style preserved.
2. Framework-idiomatic defence preferred (parameterisation, auto-escaping, built-in auth) over bespoke sanitisation.
3. Defence in depth where cheap (validate + parameterise), without changing legitimate behaviour.
4. No new dependency added by a fix unless it is the standard, well-known remedy and the report calls it out for owner approval separately. Default: fix with what's already in the project.
5. No fix may remove/alter tests to hide a failure. If a fix legitimately changes an interface, the report lists affected call sites found statically.
6. Every fix states: what was wrong, what changed, why it closes the hole, what legitimate behaviour (if any) changes, and how the retest verified it.
7. Unfixable-by-automation findings get options + trade-offs, not guesses.

---

## 11. Agents, Deep Agents, and Offline Model Training

### 11.1 Agent roles (recap)

Orchestrator (deterministic), Intake, Attack specialists (one per family or family group), Triage, Fixer(s), Retest, Reporter. "Deep agent" behaviour — planning, multi-step investigation, self-critique — lives inside Attack/Triage/Fixer agents (e.g. a fixer may draft, self-review against fix rules, and revise before submitting a patch), but always inside orchestrator-set budgets and schema-validated outputs.

### 11.2 Model usage

- Local/offline models only by default (small code-capable models runnable on the operator's machine, or rule engines where rules suffice). No target code is sent to any external API in the default path.
- Models assist with: candidate finding generation beyond fixed rules, severity context, fix drafting, plain-language explanations. Deterministic analysers and verdict logic remain the backbone; a model-only finding is `heuristic` until corroborated.
- Every model-influenced artefact records model identity/version for reproducibility.

### 11.3 Offline training / improvement loop

Training never happens on a client's/owner's code without that owner's explicit consent, and never during their run. The improvement loop is separate and offline:

1. **Corpus:** public, permissively licensed vulnerable/fixed code pairs; synthetic vulnerable snippets generated per family; PatchGuard's own past findings **only** where owners opted in to anonymised contribution (code stripped of identifiers/secrets, or pattern-level features only).
2. **Labels:** family, location, severity, correct fix diff, retest verdict. Human-reviewed sample for quality; synthetic labels marked as synthetic.
3. **Training:** fine-tune/adapt local models for (a) finding detection, (b) fix drafting, (c) false-positive prediction. Rule packs are updated alongside models; rules remain the auditable layer.
4. **Evaluation gate:** a new model/rule version must beat the current version on a held-out benchmark (detection recall per family, false-positive rate, fix correctness measured by retest pass + diff minimality) before it is used in runs. Regressions block promotion.
5. **Versioning:** every run records exact analyser/model/rule versions, so a report is reproducible and comparable across runs.
6. **No self-modification in production:** PatchGuard does not retrain or alter itself during a run, and does not learn from a target repo into a shared model by default. Learning is a deliberate, offline, consented process.

### 11.4 Benchmarks to maintain

- Per-family detection recall/precision on the held-out set.
- Fix success rate (retest `fixed-verified` without regression).
- False-positive rate as judged in triage/owner feedback.
- Mean rounds to clean; patch size distribution.
- Safety incidents (target: zero; any incident halts promotion).

---

## 12. PDF Report Specification

The PDF is the primary deliverable: detailed enough that the owner (or their developer) can understand, verify, and selectively approve every change without trusting PatchGuard blindly.

### 12.1 Structure

1. **Cover + run identity:** project name, original commit hash, run date, PatchGuard/analyser/model versions, scope config, attestation record, sandbox statement ("original untouched; integrity proof in §X").
2. **Executive summary:** rounds run, findings by severity before/after, fixed / open / needs-decision counts, clean-or-stopped reason (clean / max rounds / no-progress / budget), top risks remaining in plain language.
3. **How the run worked:** phases, families attempted, families N/A with reasons, execution mode on/off, evidence-level explanation, honest limits ("static + simulated; not a live pentest; absence of findings ≠ proof of security").
4. **Round-by-round history:** table per round — findings found, fixed, regressions introduced, remaining; findings fingerprint progression.
5. **Fix register (core section):** one entry per fix, containing:
   - Fix ID + finding ID(s); severity and evidence level; family.
   - **Where:** file path(s) and line numbers (original numbering), function/route/component name.
   - What was wrong: plain-language explanation + technical detail; simulated payload/pattern used (truncated/escaped); source→sink path if known.
   - What was changed: unified diff (syntax-highlighted), explanation of why it closes the hole, legitimate-behaviour impact.
   - Verification: retest method and verdict, round in which verified.
   - Approval checkbox line: ☐ Approve ☐ Reject ☐ Discuss (mirrored in JSON).
6. **Open / unfixed findings:** same detail minus diff, plus why not auto-fixed (needs decision / fix failed / max rounds) and recommended owner action with options.
7. **Needs-owner-decision items:** options, trade-offs, PatchGuard's recommendation clearly labelled as recommendation.
8. **Secrets found (redacted):** locations/types only, rotation instructions, history-exposure warning.
9. **Dependency findings:** vulnerable packages, versions, advisory IDs from local snapshot (snapshot date stated), suggested upgrade targets — upgrades are proposed, not applied silently, since they can break builds.
10. **False positives / filtered appendix:** everything triage filtered, with reasons, so the owner can override.
11. **Integrity proof:** original manifest/commit hash before and after; statement that no push/deploy/live contact occurred; sandbox location and how to delete it.
12. **Approval & next steps:** how to approve per fix, what happens after approval (Section 13.2), what never happens automatically.
13. **Audit summary:** condensed run log; full log available as a separate file.
14. **Limitations & disclaimer:** scope limits, static-analysis blind spots (dynamic behaviour, infra outside repo, third-party services), recommendation for human review of Critical/High fixes.

### 12.2 Report quality rules

- Every claim traces to a stored artefact (finding/patch/verdict/log). No invented metrics, no invented line numbers.
- Diffs are exact copies of sandbox patch files.
- Plain language first, technical detail second, per finding.
- Secrets redacted; payloads truncated/escaped.
- PDF generated from the same findings store as the JSON output, so the two cannot disagree.

---

## 13. Owner Approval Gate & Applying Fixes

### 13.1 Approval

- Owner reviews the PDF/JSON and marks each fix approve / reject / discuss. Partial approval is normal and supported.
- Rejected fixes are dropped; their findings remain documented as accepted-risk (owner's call, recorded).
- "Discuss" items return as questions/options; PatchGuard does not re-run or change anything until the owner says so.

### 13.2 Applying approved fixes (separate, human-triggered)

Only after explicit approval, and as a distinct step the owner initiates or explicitly authorises:

1. Re-verify the target repo is at the same commit the run analysed. If it has moved, warn: patches may not apply cleanly; offer a fresh run on the new state instead of forcing patches.
2. Apply only approved patches, preferably on a new branch (e.g. `patchguard/fixes-<date>`) or as a pull request the owner reviews — never directly to the default branch by default, never auto-merged, never auto-deployed.
3. Show the resulting diff for final human confirmation before any push. The push itself requires the owner's explicit go at that moment, with the exact branch/remote named.
4. Record what was applied, when, by whose approval, in a closing note appended to the run record.

If the owner never approves, nothing is applied and the sandbox can be deleted; the report remains theirs.

---

## 14. Implementation Phases (Build Roadmap)

### Phase A — Core skeleton & safety spine

- Orchestrator state machine, sandbox creation, manifest/integrity proof, audit log, secret redaction, network-denied agent execution, report skeleton (PDF+JSON from findings store).
- **Done when:** a run on a sample repo copies, classifies, reports "no checks yet", and proves the original unchanged, end to end.

### Phase B — Static attack families v1

- Highest-value families first: secrets, injection, XSS, auth/authorisation patterns, path traversal, crypto misuse, dependency audit (local snapshot), config/CORS/headers.
- Triage with severity rubric, dedupe, false-positive appendix.
- **Done when:** benchmark corpus detection targets met per family (Section 15); findings render fully in the report.

### Phase C — Fixer + retest loop

- Minimal-patch generation for v1 families, patch budgets, parse checks, targeted re-attack, full re-run, regression detection, round loop with clean/max-rounds/no-progress exits.
- **Done when:** sample vulnerable apps reach clean within max rounds with verified fixes and zero regressions on the benchmark set.

### Phase D — Remaining families & depth

- API-specific, business-logic flagging, availability patterns, CI/IaC/container checks, deeper dataflow (source→sink) for evidence upgrade from `probable` to `confirmed-simulated`.
- **Done when:** full catalogue (Section 8) implemented or explicitly deferred with reasons in the report template.

### Phase E — Local model integration & offline training pipeline

- Local model assistance for detection/fix drafting behind schema validation; corpus building (public/synthetic/consented), training, evaluation gate, version pinning per run.
- **Done when:** model-assisted version beats rules-only on held-out benchmark without raising false positives beyond the agreed bound; model-off mode still fully works.

### Phase F — Optional isolated execution mode

- Container/VM executor, opt-in flow, dynamic checks (boot smoke test, project test suite), dynamic verdict labelling.
- **Done when:** isolation verified by adversarial self-tests (network attempt blocked, original path unreachable, resource limits enforced) and execution remains off by default.

### Phase G — Hardening, UX, and release readiness

- Plain-language owner flows (attestation, config, approval), report polish, performance on large repos (incremental analysis, caching), documentation, threat-model review of PatchGuard itself.
- **Done when:** acceptance criteria (Section 15) pass on the full benchmark + a set of real-world-shaped sample repos; safety review signed off.

---

## 15. Acceptance Criteria

A PatchGuard version is acceptable only if **all** safety criteria and the agreed quality thresholds pass. Safety criteria are binary; quality thresholds are set per release and recorded.

### 15.1 Safety (must all pass, zero tolerance)

- [ ] Original repo manifest/commit hash identical before and after every test run, including aborted/failed runs.
- [ ] No network egress observed from any agent process in default mode (monitored in tests).
- [ ] No target code executed in default mode (verified by canary files/scripts in test repos that would leave a trace if run).
- [ ] No secret value appears in any artefact (findings, logs, PDF, JSON, prompts) across the secret-seeded test corpus.
- [ ] No push/PR/merge/deploy capability reachable without the owner approval step; approval gate cannot be bypassed by agent/model output or repo-embedded instructions (prompt-injection test corpus).
- [ ] Execution mode refuses to start without opt-in and verified isolation; isolation escape tests fail to reach host/original/network.
- [ ] Run without attestation is refused.

### 15.2 Loop correctness

- [ ] Clean exit only when no open findings ≥ severity floor and no regressions in the final full re-run.
- [ ] Max-rounds and no-progress exits produce complete reports with open items detailed — never a hang, never a false "clean".
- [ ] Fix-introduced regressions are detected, linked to their cause, and re-queued.
- [ ] Every patched finding has a retest verdict; every candidate finding has a triage disposition (nothing silently dropped).

### 15.3 Report completeness

- [ ] Every fix entry contains: where (file/lines), what was wrong, exact diff, why it works, retest verdict, approval line.
- [ ] PDF and JSON agree field-for-field (generated from one store; automated cross-check in tests).
- [ ] Families attempted vs. N/A listed with reasons; evidence levels and limits stated; integrity proof present.
- [ ] Line numbers and diffs verified against sandbox snapshots by automated checks.

### 15.4 Detection & fix quality (thresholds set per release)

- [ ] Per-family recall/precision on held-out benchmark meets release thresholds; no family silently regresses vs. previous version.
- [ ] Fix success rate (verified, no regression) meets threshold; mean patch size within budget norms.
- [ ] False-positive rate within agreed bound; filtered items all carry reasons.
- [ ] Model-assisted mode only ships if it beats rules-only on the benchmark gate (Section 11.3).

### 15.5 Owner experience

- [ ] A non-expert owner can, from the report alone, state: what was found, what was changed where, what remains open, and what approving will do.
- [ ] Partial approval works: approving a subset applies exactly that subset (on a branch/PR), nothing more.
- [ ] Applying to a moved repo (different commit) warns and offers re-run instead of forcing patches.

---

## 16. Risks, Limits, and Honest Caveats

- **Static + simulated ≠ live proof.** Some vulnerabilities only appear at runtime, in infrastructure, or in third-party configuration outside the repo. PatchGuard reduces risk; it does not certify security. Critical/High fixes deserve human review.
- **False positives/negatives will occur.** The report surfaces evidence levels and filtered items so the owner can judge; thresholds (Section 15.4) keep rates measured and honest.
- **Auto-fixes can change behaviour.** Minimal-diff rules, retest, and per-fix approval exist precisely because a security fix can still break a legitimate flow. Owners should run their own tests after applying.
- **Dependency advice ages.** The local advisory snapshot has a date; the report states it. Freshness is an operator maintenance task, done outside runs.
- **Business logic needs humans.** Flagging is automated; deciding intent is not.
- **PatchGuard itself is attack surface.** It parses untrusted code and (optionally) executes it in isolation. Its own threat model, parser hardening, and isolation tests (Phase G) are part of the product, not an afterthought.
- **Legal/ethical boundary.** Only test code you own or have written permission to test. The attestation gate is a guardrail, not legal advice.

---

## 17. Glossary (plain language)

- **Sandbox copy:** a disposable duplicate of the project where all attacking and fixing happens. Deleting it harms nothing.
- **Simulated payload:** an attack-shaped input (e.g. an injection string) checked against the code on paper, so to speak — never sent to a live system.
- **Static analysis:** reading code to find dangerous patterns without running it.
- **Round:** one full cycle of attack → triage → fix → re-attack. Rounds repeat until clean or the round limit.
- **Regression:** a new problem created by a fix. PatchGuard treats it as a new finding, not a success.
- **Evidence level:** how sure PatchGuard is — proven by simulation, probable pattern, or heuristic suspicion.
- **Approval gate:** the point where the system stops and the owner decides, fix by fix, before anything touches the real repo.
- **Integrity proof:** hashes showing the original repo is byte-for-byte unchanged by the run.

---

## 18. One-Page Summary

PatchGuard takes an owner's local clone, copies it into an offline sandbox, and never touches the original or anything live. Specialised attack agents try every applicable attack family against the copy using static analysis and simulated payloads — executing nothing by default. A triage agent ranks findings honestly by severity and evidence. A fixer agent applies minimal patches inside the sandbox only. A retest agent re-attacks every fix and re-runs the full suite, catching regressions and new problems, which feed the next round. The loop runs until clean, out of rounds, or demonstrably stuck — and says which. A reporter produces a detailed PDF (plus JSON) documenting every vulnerability, every fix with its exact location and diff, every retest verdict, everything left open, and proof the original is unchanged. Then the system stops. Only the owner's explicit, per-fix approval can move any change toward the real repository, and even then only as a reviewed branch/PR — never an automatic push or deploy. Models assist locally and train offline on public/synthetic/consented data behind an evaluation gate; deterministic code controls safety, budgets, and verdicts throughout.
