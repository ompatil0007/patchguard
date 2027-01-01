# PatchGuard — Research Report and Product Specification

Date: 1 January 2027  
Status: Standalone project. Replica is not touched, merged, or modified.  
Current prototype: deterministic offline diff reviewer, 24/24 tests passing.

## 1. Honest starting point

CodeRabbit's core review engine is closed-source and hosted. Its public
GitHub organisation contains companion tools, plugins, skills and demos, not
the proprietary review implementation. Therefore nobody outside CodeRabbit
can truthfully claim to have read every internal function. What can be learned
legally and reliably is its public behaviour and architecture from official
documentation, engineering articles, Google Cloud's architecture case study,
independent empirical research, benchmarks, talks and videos.

PatchGuard must be a clean-room product inspired by the problem, not a copy of
CodeRabbit code, branding, prompts, or proprietary internals.

### Vedant / “syphix” reference

The voice transcript was unclear. Public search found:

- `vedant91/techinical-seminar`, already credited in Om's dual-hybrid RAG
  project. It is not a code-review engine.
- Siphrix, an AI-action audit/risk monitor. Its useful lesson for PatchGuard
  is auditability: record what an agent inspected, decided and suggested,
  rank risk, mask secrets, and do not silently block work. No evidence was
  found that Siphrix is Vedant's repository, so PatchGuard should not claim
  that connection without the exact link from Om.

## 2. What CodeRabbit actually does

Public sources describe a pipeline, not merely “send diff to an LLM”:

1. A pull-request webhook enters a lightweight service.
2. Billing/permission checks run and the job is queued.
3. A worker clones the repository into an isolated sandbox/microVM.
4. Dependencies may be installed and the project built.
5. More than 20 linters and static/security scanners run.
6. A context engine collects the diff, code graph, symbol definitions and
   usages, linked issues, CI logs, lint output, past PRs, team instructions
   and remembered review preferences.
7. Cheap models compress large context; stronger reasoning models investigate
   selected areas using shell/search/AST tools inside the sandbox.
8. Findings are verified/filtered, deduplicated and ranked.
9. The PR receives a walkthrough, summary, diagrams where useful, inline
   comments, suggested fixes, severity labels and pre-merge checks.
10. Developers can chat with the reviewer; accepted preferences become
    “learnings” for future reviews.
11. New commits trigger incremental review rather than repeating everything.
12. Approval/request-changes behaviour can be configured as a merge gate.

The important lesson: review quality comes mainly from context preparation,
deterministic tools, verification and noise control. The model is only one
stage.

## 3. Evidence and failure modes

Independent research on CodeRabbit in the wild analysed 31,073 review/feedback
pairs from 10,191 PRs across 239 repositories. It found 36.4% accepted, 7.3%
triggered discussion and 56.3% rejected. Rejections came from false positives,
redundant/out-of-scope suggestions and misalignment with developer intent or
team practice. Functional concerns dominated, but were also more likely to be
invalid. Acceptance improved over time.

Other benchmark results vary widely by dataset and grading method. This means
PatchGuard must never advertise a single accuracy number without publishing
the dataset, labelling method, precision, recall, severity breakdown and
false-positive rate.

Design consequences:

- Precision matters more than comment volume.
- Nitpicks must be separated from blocking findings.
- Every finding needs evidence: exact line, triggering condition, impact and
  a concrete fix.
- Duplicate root causes must be grouped.
- Intentional trade-offs need suppression with a reason, remembered per repo.
- The reviewer must know when not to comment.
- Human acceptance/rejection must be measured continuously.

## 4. PatchGuard product definition

PatchGuard is a local-first, zero-cost-by-default review agent for code written
by humans or AI agents. It reviews a change before merge and answers:

1. What changed, in logical cohorts rather than a flat file list?
2. What can break, leak, regress, or behave differently?
3. Which findings are proven, probable, or merely style preferences?
4. What exact fix or test would resolve each finding?
5. Is this change safe to merge under this repository's own rules?

### Non-goals

- It does not replace human review for architecture, product or legal calls.
- It does not auto-merge.
- It does not modify code without explicit approval.
- It does not send private code to a paid/cloud model by default.
- It does not claim whole-repository safety from a diff-only review.

## 5. Complete architecture

```text
GitHub / GitLab / local CLI / IDE
              |
        Event + identity check
              |
        Job queue + idempotency
              |
     Isolated read-only sandbox
              |
  +-----------+-------------+----------------+
  |           |             |                |
Diff parse  Repo context  Deterministic    Intent context
+ cohorts   code graph    linters/SAST     issue/PR/rules
  |           |             |                |
  +-----------+------ Evidence pack -------+
                          |
                 Optional LLM investigator
                 (read-only tools, budgeted)
                          |
              Verification + deduplication
                          |
        Severity / confidence / merge-risk scoring
                          |
     Walkthrough + inline findings + pre-merge checks
                          |
        Human accept / reject / suppress / teach
                          |
                  Learnings + audit log
```

### 5.1 Intake

- GitHub App webhooks for PR opened, synchronised, reopened and comment
  commands; later GitLab/Bitbucket/Azure DevOps adapters.
- Local CLI for staged, unstaged, branch and commit-range diffs.
- IDE mode for pre-PR review.
- Idempotency key: repository + PR + head SHA + configuration hash.
- Cancel or supersede stale reviews when a newer commit arrives.
- Incremental review: only new/changed hunks plus affected callers/tests.

### 5.2 Sandbox and safety

- Untrusted repository code is never executed on the host.
- Read-only checkout by default; network disabled unless a named integration
  requires it.
- CPU, memory, time, output and file-count limits.
- Secrets are masked before storage, prompts, logs and reports.
- Prompt-injection defence: repository text, issues and comments are data,
  never instructions. Tool permissions are fixed by PatchGuard, not by repo
  content.
- No write token in the analysis sandbox. A separate publisher service posts
  the finished review with least-privilege permissions.
- Suggested patches are generated as proposals and applied only after human
  approval or an explicit repository policy.

### 5.3 Context engine

For each changed symbol/file, collect only relevant evidence:

- Diff hunks with old/new line mapping.
- Definitions, references, callers, callees, imports and exports.
- Related tests and recent failures.
- API/schema/config/migration relationships.
- Linked issue and PR description: intended behaviour and out-of-scope areas.
- Repository instructions: `AGENTS.md`, contribution guide, style rules.
- Past accepted/rejected findings and suppressions.
- CI status and failing log excerpts.
- Dependency changes and known vulnerability data when available.

Context must be budgeted and cited. If context is missing, confidence drops;
PatchGuard must say “not verified” instead of inventing certainty.

### 5.4 Deterministic analysis layer

Run existing tools instead of reinventing them:

- Secrets: gitleaks/trufflehog-style patterns with redaction.
- Python: Ruff, Bandit, mypy/pyright where configured.
- JavaScript/TypeScript: ESLint, TypeScript compiler, Biome.
- Security: Semgrep rules, dependency audit, IaC/container scanners.
- Formatting and generated/lockfile handling.
- Test-impact analysis: changed code without corresponding tests.
- API/schema compatibility, migration safety, feature-flag and config checks.

Each tool result is normalised into one finding schema with provenance.

### 5.5 LLM investigator layer (optional)

- Off by default for zero cost/privacy; bring-your-own free/local model.
- Receives an evidence pack, not the whole repository blindly.
- Read-only tools: search, symbol lookup, file slice, test list, git history.
- Must return structured findings with file, line, evidence, impact, fix and
  confidence.
- Findings for files/lines outside the change are rejected unless they prove
  a direct regression caused by the change.
- A second verification pass tries to disprove each serious finding.
- Model, prompt version, token/cost budget and tool calls are audit-logged.

### 5.6 Finding quality gate

Before publishing, every finding passes:

1. Anchor check: line exists in the reviewed head SHA.
2. Evidence check: quoted code/context supports the claim.
3. Duplicate check: same root cause grouped once.
4. Scope check: introduced or worsened by this change.
5. Severity check: impact × likelihood × blast radius.
6. Confidence check: proven / probable / speculative.
7. Actionability check: concrete fix or test exists.
8. Noise budget: blocking findings first; nitpicks collapsed.

Verdicts:

- **Approve**: no blocking finding and required checks pass.
- **Comment**: useful non-blocking findings only.
- **Request changes**: proven critical/high issue or failed required check.
- **Needs human decision**: intent, trade-off or missing context prevents a
  safe automated verdict.

### 5.7 Walkthrough

Group changes into dependency-ordered cohorts, for example:

schema → domain logic → API → UI → tests → docs/config.

Each cohort gets a short summary, risk notes and links to exact hunks. Large
PRs also get a “review this first” path and files safe to skim.

### 5.8 Pre-merge checks

Built-in and custom checks, each `off | warning | error`:

- PR title/description explains intent and testing.
- Linked issue is actually addressed; no unrelated scope creep.
- Tests added/updated for behaviour changes.
- Migration has rollback/backfill plan.
- Public API/config change is documented.
- Security-sensitive paths receive required human reviewer.
- Custom repository rules in plain language with deterministic examples.

### 5.9 Learnings and suppressions

- Accept/reject/suppress actions require a reason category.
- Learnings are scoped local-first per repository; organisation sharing is
  opt-in.
- A learning can change style preference, never disable a critical security
  rule silently.
- Suppressions expire or are rechecked when surrounding code changes.
- Users can inspect, edit and delete every learning.

### 5.10 Audit trail

Borrowing the Siphrix lesson, PatchGuard records:

- reviewed SHA, configuration hash, tools and versions;
- context sources used;
- findings shown, suppressed, accepted and rejected;
- model/tool calls if enabled;
- verdict and who overrode it;
- secret-redacted evidence only.

This makes every review reproducible and defensible.

## 6. Current prototype vs target

Already built in `~/workspace/patchguard`:

- Unified-diff parser with exact added-line numbers.
- 18 deterministic security/correctness/quality rules.
- Secret redaction, confidence, severity, risk score and verdict.
- Markdown, JSON, SARIF and dry-run GitHub review payload.
- Configuration, ignore paths, test requirement and CI exit gate.
- Optional LLM prompt builder and hallucination guard.
- 24/24 tests passing.

Missing before it can be called production-grade:

- Repository code graph and cross-file context.
- Real linter/SAST adapters.
- Incremental PR review and comment-thread lifecycle.
- GitHub App authentication/webhooks and publisher service.
- Sandbox execution for untrusted code/builds/tests.
- Walkthrough cohorts and suggested-patch verification.
- Learnings/suppression store and feedback analytics.
- Benchmark dataset with precision/recall measurement.
- IDE extension and multi-host adapters.

## 7. Evaluation plan

PatchGuard must be measured before it is trusted:

- Build a labelled set from historical bug-fix PRs: review the parent diff,
  check whether PatchGuard finds the known bug.
- Include clean PRs to measure false positives.
- Report precision, recall, F1, comments per PR, acceptance rate and
  time-to-review by severity and language.
- Separate deterministic-rule results from LLM results.
- Replay the same benchmark after every rule/model/prompt change.
- Human reviewers label findings blind where possible.
- Release gate example: no critical false negatives in the regression set,
  blocking-finding precision at least 80%, nitpicks never block merge.
  These are targets to prove, not claims.

## 8. Build roadmap

### Phase 1 — trustworthy local reviewer

- AST-aware Python/TypeScript checks.
- Ruff/ESLint/Semgrep/gitleaks adapters when installed.
- Better deduplication, suppression file, baseline for old issues.
- Benchmark harness and labelled sample set.

### Phase 2 — repository context

- Symbol index, import/call graph, related-test finder.
- Issue/PR intent input.
- Cohort walkthrough.
- Optional local/free LLM investigator with verification pass.

### Phase 3 — GitHub product

- GitHub App, webhook queue, incremental reviews, inline threads.
- Pre-merge checks, approval policy, learnings UI.
- Sandbox worker and audit dashboard.

### Phase 4 — broader platform

- IDE extension, GitLab/Bitbucket/Azure DevOps.
- Organisation policies, multi-repo context, MCP knowledge sources.
- Suggested fixes verified by tests in sandbox, human-approved apply.

## 9. Acceptance criteria for “perfect from every side”

PatchGuard is ready only when all are true:

- No private code leaves the machine in default mode.
- No secret value appears in any report or log.
- Every blocking finding is anchored, evidenced and reproducible.
- Clean changes usually receive a short approval, not noise.
- Repeated commits do not duplicate comments.
- A malicious repository cannot prompt-inject tools or steal tokens.
- Benchmark precision/recall and acceptance rate are published honestly.
- Human override is always possible and recorded.
- Replica integration, if ever wanted, is a separate explicit approval.

## Sources

- CodeRabbit documentation and configuration reference:
  https://docs.coderabbit.ai/reference/configuration
- CodeRabbit pre-merge checks:
  https://docs.coderabbit.ai/pr-reviews/pre-merge-checks
- CodeRabbit context engineering:
  https://www.coderabbit.ai/blog/context-engineering-ai-code-reviews
- CodeRabbit review walkthroughs:
  https://www.coderabbit.ai/blog/coderabbit-review-reads-a-pr-how-author-would-explain-it
- Google Cloud architecture case study:
  https://cloud.google.com/blog/products/ai-machine-learning/how-coderabbit-built-its-ai-code-review-agent-with-google-cloud-run
- Empirical study of CodeRabbit feedback, arXiv:2607.03316:
  https://arxiv.org/abs/2607.03316
- Signal65 AI code-review evaluation:
  https://signal65.com/wp-content/uploads/2026/03/Signal65-Insights_Evaluating-AI-Code-Review-Tools.pdf
- Siphrix public package description:
  https://pypi.org/project/siphrix/2.3.0/
- Video/talk leads reviewed by title/description:
  https://www.youtube.com/watch?v=PcQDIQR9qyA and
  https://www.youtube.com/watch?v=CXU8VW9M7kU
