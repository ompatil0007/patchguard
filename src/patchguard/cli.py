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
    p = argparse.ArgumentParser(prog="patchguard", description="Offline CodeRabbit-style diff review agent")
    src = p.add_mutually_exclusive_group()
    src.add_argument("--diff", help="path to a unified diff file ('-' for stdin)")
    src.add_argument("--repo", help="git repo path; reviews `git diff <rev>` (read-only)")
    p.add_argument("--rev", default="HEAD", help="git revision/range for --repo (default HEAD)")
    p.add_argument("--config", help="JSON config path")
    p.add_argument("--format", choices=["markdown","json","sarif","github"], default="markdown")
    p.add_argument("--fail-on", choices=[s.value for s in Severity], default="high",
                   help="exit 1 if any finding is at/above this severity (default high)")
    p.add_argument("--out", help="write report to this file instead of stdout")
    p.add_argument("--check-updates", metavar="HTTPS_MANIFEST_URL",
                   help="ONLINE (explicit): check rule-pack manifest; core review stays offline")
    p.add_argument("--doctor", action="store_true", help="offline health/rules check")
    p.add_argument("--chains", action="store_true", help="include attack-chain correlation (json)")
    p.add_argument("--verify-after", metavar="DIFF", help="verify-gate: diff after fix vs --diff before")
    p.add_argument("--download-pack", metavar="PATH",
                   help="with --check-updates: download pack to PATH after SHA-256 verify (never executed)")
    args = p.parse_args(argv)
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
    if args.chains and args.format == "json":
        from .advanced import attack_chains
        d = result.to_dict(); d["attack_chains"] = attack_chains(result.findings)
        output = json.dumps(d, indent=2) + "\n"
    else:
        output = rendered(result) if rendered else json.dumps(pr_review_payload(result), indent=2) + "\n"
    if args.out: Path(args.out).write_text(output, encoding="utf-8")
    else: sys.stdout.write(output)
    threshold = Severity(args.fail_on).rank
    return 1 if any(f.severity.rank >= threshold for f in result.findings) else 0

if __name__ == "__main__":
    raise SystemExit(main())
