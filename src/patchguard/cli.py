from __future__ import annotations
import argparse, json, subprocess, sys
from pathlib import Path
from .config import Config
from .engine import review_diff
from .github import pr_review_payload
from .models import Severity
from .report import to_json, to_markdown, to_sarif

def _git_diff(repo: str, rev: str) -> str:
    # Read-only: `git diff` never mutates the repository.
    proc = subprocess.run(["git","-C",repo,"diff",rev], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise SystemExit(f"git diff failed: {proc.stderr.strip()[:500]}")
    return proc.stdout

def main(argv: list[str] | None = None) -> int:
    # Friendly errors, never a traceback, for the mistakes users
    # actually make: missing file, directory instead of file, or an
    # optional ML dependency (numpy/torch) not installed.
    try:
        return _run(argv)
    except (FileNotFoundError, IsADirectoryError, PermissionError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}), file=sys.stderr)
        return 2
    except ModuleNotFoundError as exc:
        print(json.dumps({"status": "error",
                          "error": f"optional dependency missing: {exc.name}; "
                                   "install with: pip install 'patchguard[ml]' "
                                   "(training: 'patchguard[train]', Step 6 "
                                   "CodeBERT: 'patchguard[pretrained]')"}),
              file=sys.stderr)
        return 2

def _run(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="patchguard", description="Offline CodeRabbit-style diff review agent")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--diff", help="path to a unified diff file ('-' for stdin)")
    src.add_argument("--repo", help="git repo path; reviews `git diff <rev>` (read-only)")
    p.add_argument("--rev", default="HEAD", help="git revision/range for --repo (default HEAD)")
    p.add_argument("--config", help="JSON config path")
    p.add_argument("--format", choices=["markdown","json","sarif","github"], default="markdown")
    p.add_argument("--fail-on", choices=[s.value for s in Severity], default="high",
                   help="exit 1 if any finding is at/above this severity (default high)")
    p.add_argument("--out", help="write report to this file instead of stdout "
                                  "(with --selfdrive: output DIRECTORY, result.json written inside)")
    p.add_argument("--check-updates", metavar="HTTPS_MANIFEST_URL",
                   help="ONLINE (explicit): check rule-pack manifest; core review stays offline")
    p.add_argument("--doctor", action="store_true", help="offline health/rules check")
    p.add_argument("--chains", action="store_true", help="include attack-chain correlation (json)")
    p.add_argument("--verify-after", metavar="DIFF", help="verify-gate: diff after fix vs --diff before")
    p.add_argument("--download-pack", metavar="PATH",
                   help="with --check-updates: download pack to PATH after SHA-256 verify (never executed)")
    # Cyphex-inspired offline modes (original implementation, see cyphex.py)
    p.add_argument("--scan", metavar="PATH", help="whole-folder SAST scan (read-only, offline)")
    p.add_argument("--agents", action="store_true", help="10 static DeepAgent specialists + hypotheses (json, with --diff/--scan)")
    p.add_argument("--council", action="store_true", help="deterministic reviewer council + fact-check (json, with --diff/--scan)")
    p.add_argument("--genome-benchmark", action="store_true", help="behavioural-genome precision/recall/F1 (offline)")
    p.add_argument("--coevolve", action="store_true", help="red/blue co-evolution of the genome (offline)")
    p.add_argument("--autofix", metavar="FILE", help="template auto-fix DRY-RUN diff for FILE (never writes)")
    p.add_argument("--rasp", choices=["js", "py"], help="print original RASP shield snippet")
    p.add_argument("--sandbox-plan", metavar="PATH", help="framework detect + proposed Dockerfile (executes nothing)")
    # SelfDrive: sandbox copy -> scan -> simulated attacks -> fixes -> re-scan,
    # ending at an owner-approval gate (never touches the original, no push).
    p.add_argument("--selfdrive", metavar="PATH",
                   help="SelfDrive loop on PATH (file/dir); fixes land only in --out/sandbox")
    p.add_argument("--max-rounds", type=int, default=5,
                   help="SelfDrive max scan/fix rounds (default 5)")
    p.add_argument("--run-target-tests", action="store_true",
                   help="SelfDrive only: run unittest in the sandbox (timeout, stripped env); "
                        "off by default so target code is never executed")
    # Real-data training: PrimeVul paired splits already downloaded into
    # data/real/primevul/ (gitignored); training itself is fully offline.
    p.add_argument("--train-real", action="store_true",
                   help="train 6 models + stacking ensemble on real PrimeVul "
                        "paired data (offline; see REAL_DATA_TRAINING.md)")
    p.add_argument("--real-data-dir", metavar="PATH",
                   help="PrimeVul paired JSONL directory (default data/real/primevul)")
    # Step 1 reliability: FULL PrimeVul unpaired (~236k functions),
    # same 73 features, class-weighted; see REAL_DATA_TRAINING.md.
    p.add_argument("--train-big", action="store_true",
                   help="Step 1: train on full PrimeVul unpaired data "
                        "(offline; data/real/primevul_full/)")
    p.add_argument("--train-neural3m", action="store_true",
                   help="Step 2: train ~3M-param neural model with "
                        "anti-confusion paired+matched training "
                        "(needs PyTorch; offline data)")
    p.add_argument("--neural3m", metavar="FILE",
                   help="score FILE with the trained neural3m model "
                        "(numpy inference; prioritisation signal)")
    p.add_argument("--train-token", action="store_true",
                   help="Step 2 token features: train hashed token "
                        "unigram/bigram pairwise model on paired "
                        "PrimeVul (needs PyTorch; offline data)")
    p.add_argument("--token", metavar="FILE",
                   help="score FILE with the trained token model "
                        "(stdlib inference; prioritisation signal)")
    p.add_argument("--train-struct", action="store_true",
                   help="Step 3: train structural/data-flow channel + "
                        "calibrated token ensemble with abstention "
                        "(numpy; offline data)")
    p.add_argument("--struct", metavar="FILE",
                   help="score FILE with Step 3 ensemble "
                        "(token+structural, calibrated, may abstain)")
    p.add_argument("--train-taint", action="store_true",
                   help="Step 4: train data-flow/taint channel + "
                        "calibrated token+structural+taint ensemble "
                        "(numpy; offline data)")
    p.add_argument("--taint", metavar="FILE",
                   help="score FILE with Step 4 ensemble and print "
                        "source->sink taint flows (may abstain)")
    p.add_argument("--train-inter", action="store_true",
                   help="Step 5: train inter-procedural channel + "
                        "calibrated 4-way ensemble (numpy; offline data)")
    p.add_argument("--inter", metavar="FILE",
                   help="score FILE with Step 5 ensemble and print "
                        "inter-procedural flows (may abstain)")
    p.add_argument("--download-codebert", action="store_true",
                   help="ONLINE (explicit): download frozen INT8 "
                        "CodeBERT weights (126 MB, MIT, sha256-"
                        "pinned) for Step 6; inference then offline")
    p.add_argument("--train-pretrained", action="store_true",
                   help="Step 6: train linear probe on frozen "
                        "CodeBERT embeddings + calibrated 5-way "
                        "ensemble (onnxruntime; offline data, "
                        "embeddings cached)")
    p.add_argument("--pretrained", metavar="FILE",
                   help="score FILE with Step 6 ensemble (frozen "
                        "CodeBERT channel; may abstain)")
    args = p.parse_args(argv)
    if args.download_codebert:
        from .pretrained import download_codebert
        try:
            result = download_codebert()
        except (OSError, RuntimeError) as exc:
            print(json.dumps({"status": "error", "error": str(exc)}),
                  file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 0
    if args.pretrained:
        from .pretrained import predict_pretrained
        print(json.dumps(predict_pretrained(
            Path(args.pretrained).read_text(errors="replace")),
            indent=2))
        return 0
    if args.train_pretrained:
        from .pretrained import train_pretrained
        try:
            result = train_pretrained()
        except (FileNotFoundError, RuntimeError) as exc:
            print(json.dumps({"status": "error", "error": str(exc)}),
                  file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 0
    if args.inter:
        from .interproc import predict_inter
        print(json.dumps(predict_inter(
            Path(args.inter).read_text(errors="replace")), indent=2))
        return 0
    if args.train_inter:
        from .interproc import train_inter
        try:
            result = train_inter()
        except FileNotFoundError as exc:
            print(json.dumps({"status": "error", "error": str(exc)}),
                  file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 0
    if args.taint:
        from .taintfeat import predict_taint
        print(json.dumps(predict_taint(
            Path(args.taint).read_text(errors="replace")), indent=2))
        return 0
    if args.train_taint:
        from .taintfeat import train_taint
        try:
            result = train_taint()
        except FileNotFoundError as exc:
            print(json.dumps({"status": "error", "error": str(exc)}),
                  file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 0
    if args.struct:
        from .structfeat import predict_ensemble
        print(json.dumps(predict_ensemble(
            Path(args.struct).read_text(errors="replace")), indent=2))
        return 0
    if args.train_struct:
        from .structfeat import train_struct
        try:
            result = train_struct()
        except FileNotFoundError as exc:
            print(json.dumps({"status": "error", "error": str(exc)}),
                  file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 0
    if args.token:
        from .tokenfeat import predict_token
        print(json.dumps(predict_token(
            Path(args.token).read_text(errors="replace")), indent=2))
        return 0
    if args.train_token:
        from .tokenfeat import train_token
        try:
            result = train_token()
        except (FileNotFoundError, RuntimeError) as exc:
            print(json.dumps({"status": "error", "error": str(exc)}),
                  file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 0
    if args.neural3m:
        from .neural3m import predict_neural3m
        print(json.dumps(predict_neural3m(
            Path(args.neural3m).read_text(errors="replace")), indent=2))
        return 0
    if args.train_neural3m:
        from .neural3m import train_neural3m
        try:
            result = train_neural3m()
        except (FileNotFoundError, RuntimeError) as exc:
            print(json.dumps({"status": "error", "error": str(exc)}),
                  file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 0
    if args.train_big:
        from .bigtrain import train_big
        try:
            result = train_big()
        except FileNotFoundError as exc:
            print(json.dumps({"status": "error", "error": str(exc)}),
                  file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 0
    if args.train_real:
        from .realtrain import train_real
        try:
            result = train_real(data_dir=args.real_data_dir)
        except FileNotFoundError as exc:
            print(json.dumps({"status": "error", "error": str(exc)}),
                  file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 0
    if args.selfdrive:
        if args.diff or args.repo or args.scan:
            p.error("--selfdrive cannot be combined with --diff/--repo/--scan")
        from .selfdrive import run_selfdrive
        out_dir = Path(args.out or "patchguard-selfdrive-out")
        try:
            result = run_selfdrive(args.selfdrive, out_dir,
                                   max_rounds=args.max_rounds,
                                   run_tests=args.run_target_tests)
        except (FileNotFoundError, ValueError) as exc:
            print(json.dumps({"status": "error", "error": str(exc)}), file=sys.stderr)
            return 2
        out_dir.mkdir(parents=True, exist_ok=True)
        result_path = out_dir / "result.json"
        result_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({
            "status": result["status"], "source": result["source"],
            "sandbox": result["sandbox"], "result_json": str(result_path),
            "before_count": result["before_count"],
            "after_count": result["after_count"],
            "fixes": len(result["fixes"]), "rounds": len(result["rounds"]),
            "agents": result["agents"], "model_priority": result["model_priority"],
            "approval_gate": result["approval_gate"],
            "summary": result["summary"],
        }, indent=2))
        return 0
    if args.genome_benchmark or args.coevolve or args.rasp or args.sandbox_plan or args.autofix:
        from . import cyphex as cx
        if args.genome_benchmark: print(json.dumps(cx.benchmark_genome(), indent=2))
        if args.coevolve: print(json.dumps(cx.coevolve(), indent=2))
        if args.rasp: sys.stdout.write(cx.rasp_snippet(args.rasp))
        if args.sandbox_plan: print(json.dumps(cx.sandbox_plan(args.sandbox_plan), indent=2))
        if args.autofix:
            print(json.dumps(cx.autofix_text(args.autofix, Path(args.autofix).read_text(errors="replace")), indent=2))
        return 0
    if args.scan:
        from .cyphex import council_review, deep_agents_report, posture_score, scan_path
        result = scan_path(args.scan, Config.load(args.config))
        d = result.to_dict(); d["posture"] = posture_score(result)
        if args.agents: d["deep_agents"] = deep_agents_report(result)
        if args.council: d["council"] = council_review(result)
        output = json.dumps(d, indent=2) + "\n"
        if args.out: Path(args.out).write_text(output, encoding="utf-8")
        else: sys.stdout.write(output)
        threshold = Severity(args.fail_on).rank
        return 1 if any(f.severity.rank >= threshold for f in result.findings) else 0
    if args.check_updates:
        from .updates import check_updates, download_pack
        print(json.dumps(check_updates(args.check_updates), indent=2))
        if args.download_pack:
            print(f"pack saved (verified, not executed): {download_pack(args.check_updates, args.download_pack)}")
        return 0

    if args.doctor:
        from .advanced import doctor; print(json.dumps(doctor(), indent=2)); return 0
    if args.verify_after:
        from .advanced import verify_patch
        before = Path(args.diff).read_text(errors="replace") if args.diff else sys.stdin.read()
        res = verify_patch(before, Path(args.verify_after).read_text(errors="replace"))
        print(json.dumps(res, indent=2)); return 0 if res["verdict"]=="PASS" else 1
    if args.repo: text = _git_diff(args.repo, args.rev)
    elif args.diff and args.diff != "-": text = Path(args.diff).read_text(encoding="utf-8", errors="replace")
    else: text = sys.stdin.read()

    result = review_diff(text, Config.load(args.config))
    rendered = {"markdown": to_markdown, "json": to_json, "sarif": to_sarif}.get(args.format)
    if (args.chains or args.agents or args.council) and args.format == "json":
        d = result.to_dict()
        if args.chains:
            from .advanced import attack_chains
            d["attack_chains"] = attack_chains(result.findings)
        if args.agents or args.council:
            from .cyphex import council_review, deep_agents_report, posture_score
            d["posture"] = posture_score(result)
            if args.agents: d["deep_agents"] = deep_agents_report(result)
            if args.council: d["council"] = council_review(result)
        output = json.dumps(d, indent=2) + "\n"
    else:
        output = rendered(result) if rendered else json.dumps(pr_review_payload(result), indent=2) + "\n"
    if args.out: Path(args.out).write_text(output, encoding="utf-8")
    else: sys.stdout.write(output)
    threshold = Severity(args.fail_on).rank
    return 1 if any(f.severity.rank >= threshold for f in result.findings) else 0

if __name__ == "__main__":
    raise SystemExit(main())
