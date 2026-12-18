#!/usr/bin/env python3
"""CLI demo for Git Autopsy (4M-Context Cross-History Bug Archaeology on SubQ Savant 1.4 + Snap 1.3).

Supports:
- Offline deterministic demo (`--demo-pack` / default showcase view) that packs a repository or
  synthetic multi-commit git fixture, demonstrates exact token-offset math, byte-stable
  `prompt_cache_key` prefix invariance, and SubQ cold/warm vs dense pricing telemetry.
- Saved findings showcase (`--findings`) summarizing `data/findings/*.json` + `verified_showcase.json`.
- Optional live SubQ Savant 1.4 + Snap 1.3 execution (`--live <repo>` and `--ask <question>`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from git_autopsy.engine import (  # noqa: E402
    SAVANT_MODEL,
    SNAP_MODEL,
    ask_cached,
    build_prefix_messages,
    compute_cost_telemetry,
    run_autopsy,
)
from git_autopsy.packer import (  # noqa: E402
    DEFAULT_CACHE_DIR,
    DEFAULT_MAX_CHARS,
    clone_or_open,
    compute_token_distance,
    lookup_commit_tok_offset,
    lookup_file_tok_offset,
    pack_repository,
)
from git_autopsy.server import load_all_findings  # noqa: E402


def _scrub_output(text: str) -> str:
    """Ensure CLI output never prints local home directory paths or SUBQ_API_KEY."""
    out = text
    home = str(Path.home())
    if home:
        out = out.replace(home, "~")
    api_key = os.environ.get("SUBQ_API_KEY", "").strip()
    if api_key and len(api_key) >= 8:
        out = out.replace(api_key, "[REDACTED]")
    return out


def _emit(line: str = "") -> None:
    sys.stdout.write(_scrub_output(line) + "\n")


def _build_synthetic_demo_repo(base_dir: Path) -> tuple[Path, str]:
    """Create a deterministic 3-commit repository illustrating a cross-history zombie assumption."""
    repo_dir = base_dir / "demo__token_vault"
    repo_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env.update(
        {
            "LC_ALL": "C",
            "LANG": "C",
            "TZ": "UTC",
            "GIT_AUTHOR_NAME": "Autopsy Demo",
            "GIT_AUTHOR_EMAIL": "demo@example.invalid",
            "GIT_COMMITTER_NAME": "Autopsy Demo",
            "GIT_COMMITTER_EMAIL": "demo@example.invalid",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )

    def _git(*args: str, date_iso: str = "2024-03-10T12:00:00Z") -> str:
        run_env = dict(env, GIT_AUTHOR_DATE=date_iso, GIT_COMMITTER_DATE=date_iso)
        proc = subprocess.run(
            ["git", *args],
            cwd=str(repo_dir),
            env=run_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        return proc.stdout.decode("utf-8", errors="replace").strip()

    _git("init", "-q")
    _git("remote", "add", "origin", "https://github.com/demo/token_vault.git")

    (repo_dir / "src").mkdir(exist_ok=True)
    (repo_dir / "src" / "signer.py").write_text(
        "def verify_expiry(expires_at_ms: int, now_ms: int) -> bool:\n"
        "    \"\"\"Return True when token timestamp (in milliseconds) is still valid.\"\"\"\n"
        "    return now_ms < expires_at_ms\n",
        encoding="utf-8",
    )
    (repo_dir / "src" / "gateway.py").write_text(
        "from .signer import verify_expiry\n\n"
        "def authorize_request(claims: dict, now_sec: int) -> bool:\n"
        "    # Legacy caller originally converted seconds -> milliseconds.\n"
        "    return verify_expiry(claims['exp_ms'], now_sec * 1000)\n",
        encoding="utf-8",
    )
    _git("add", ".")
    _git("commit", "-q", "-m", "Initial millisecond token verifier and gateway")

    # Commit 2 changes signer contract from ms -> seconds without updating distant gateway caller.
    (repo_dir / "src" / "signer.py").write_text(
        "def verify_expiry(expires_at_sec: int, now_sec: int) -> bool:\n"
        "    \"\"\"Contract migration: timestamps are now Unix seconds (not milliseconds).\"\"\"\n"
        "    return now_sec < expires_at_sec\n",
        encoding="utf-8",
    )
    _git("add", "src/signer.py")
    _git("commit", "-q", "-m", "Migrate signer verify_expiry contract from ms to Unix seconds", date_iso="2024-08-19T15:30:00Z")
    origin_sha = _git("rev-parse", "HEAD")

    (repo_dir / "src" / "metrics.py").write_text(
        "def record_auth_decision(allowed: bool) -> dict[str, int]:\n"
        "    return {'allowed': int(bool(allowed))}\n",
        encoding="utf-8",
    )
    _git("add", "src/metrics.py")
    _git("commit", "-q", "-m", "Add auth decision telemetry helper", date_iso="2025-01-12T09:15:00Z")

    return repo_dir, origin_sha


def run_offline_pack_demo(repo_spec: str | None = None, max_chars: int = DEFAULT_MAX_CHARS) -> dict[str, Any]:
    """Demonstrate deterministic packing, token-offset math, and prefix cache invariance."""
    if repo_spec:
        repo_dir = clone_or_open(repo_spec)
        packed_a = pack_repository(repo_dir, max_chars=max_chars)
        packed_b = pack_repository(repo_dir, max_chars=max_chars)
        sample_file = next(iter(packed_a.file_offsets.keys()), "")
        sample_sha = next(iter(packed_a.commit_offsets.keys()), "")
    else:
        with tempfile.TemporaryDirectory(prefix="git_autopsy_demo_") as tmp:
            repo_dir, sample_sha = _build_synthetic_demo_repo(Path(tmp))
            packed_a = pack_repository(repo_dir, max_chars=max_chars)
            packed_b = pack_repository(repo_dir, max_chars=max_chars)
            sample_file = "src/gateway.py"

    prefix_q1 = build_prefix_messages(packed_a.corpus_text)
    prefix_q2 = build_prefix_messages(packed_b.corpus_text)
    prefix_digest_1 = hashlib.sha256(json.dumps(prefix_q1, sort_keys=True).encode("utf-8")).hexdigest()
    prefix_digest_2 = hashlib.sha256(json.dumps(prefix_q2, sort_keys=True).encode("utf-8")).hexdigest()

    file_tok = lookup_file_tok_offset(packed_a, sample_file, line=4) if sample_file else None
    commit_tok = lookup_commit_tok_offset(packed_a, sample_sha[:10]) if sample_sha else None
    bridged = (
        compute_token_distance(packed_a, sample_file, sample_sha[:10], line=4)
        if (sample_file and sample_sha)
        else None
    )

    sim_prompt_tokens = max(packed_a.pack_stats["prompt_tokens"], 2_800_000)
    cold_telemetry = compute_cost_telemetry(
        {
            "prompt_tokens": sim_prompt_tokens,
            "completion_tokens": 2400,
            "prompt_tokens_details": {"cached_tokens": 0},
        },
        ttft_ms=68400.0,
        total_ms=89200.0,
    )
    warm_telemetry = compute_cost_telemetry(
        {
            "prompt_tokens": sim_prompt_tokens,
            "completion_tokens": 1100,
            "prompt_tokens_details": {"cached_tokens": int(sim_prompt_tokens * 0.9995)},
        },
        ttft_ms=19800.0,
        total_ms=26400.0,
    )

    summary = {
        "models": {"savant": SAVANT_MODEL, "snap": SNAP_MODEL},
        "repo": packed_a.repo,
        "slug": packed_a.slug,
        "head_sha": packed_a.head_sha,
        "prompt_cache_key": packed_a.prompt_cache_key,
        "cache_key_invariant": packed_a.prompt_cache_key == packed_b.prompt_cache_key,
        "prefix_sha256_invariant": prefix_digest_1 == prefix_digest_2,
        "pack_stats": packed_a.pack_stats,
        "offset_probe": {
            "file": sample_file,
            "line": 4,
            "file_tok_offset": file_tok,
            "origin_commit_sha": sample_sha,
            "commit_tok_offset": commit_tok,
            "token_distance_bridged": bridged,
        },
        "pricing_projection_2_8m": {
            "cold_subq_usd": cold_telemetry["subq_cost_usd"],
            "warm_subq_usd": warm_telemetry["subq_cost_usd"],
            "warm_cache_hit_pct": warm_telemetry["cache_hit_pct"],
            "dense_baseline_usd": cold_telemetry["dense_cost_usd"],
        },
    }
    return summary


def print_findings_showcase(data_dir: Path | None = None) -> dict[str, Any]:
    """Load and display verified findings from `data/findings/` and `verified_showcase.json`."""
    payload = load_all_findings(data_dir) if data_dir is not None else load_all_findings()
    _emit("=== Git Autopsy — Verified Cross-History Findings ===")
    _emit(f"Repositories indexed : {payload['count']}")
    _emit(f"Total verified bugs  : {payload['total_verified_bugs']}")
    for item in payload.get("findings", []):
        slug = item.get("slug", "unknown")
        repo = item.get("repo", slug)
        pstats = item.get("pack_stats") or {}
        bugs = item.get("verified_bugs") or []
        _emit(
            f"\n- [{repo}] prompt_tokens={pstats.get('prompt_tokens', 0):,} "
            f"files={pstats.get('head_files', 0)} commits={pstats.get('commits_packed', 0)} "
            f"bugs={len(bugs)}"
        )
        for bug in bugs:
            _emit(
                f"    * {bug.get('id', 'BUG')}: [{bug.get('severity', 'high')}] {bug.get('title', '')} "
                f"(bridged={bug.get('token_distance_bridged', 0):,} tokens)"
            )
    return payload


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cli_demo.py",
        description="Git Autopsy CLI showcase — deterministic 4M-context packer & SubQ Savant 1.4 / Snap 1.3 runner",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="Optional local repo path, owner/repo, or GitHub URL to pack or autopsy",
    )
    parser.add_argument(
        "--findings",
        action="store_true",
        help="Print summary of saved findings from data/findings/*.json",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Execute live remote SubQ Snap 1.3 triage + Savant 1.4 SSE autopsy (requires SUBQ_API_KEY)",
    )
    parser.add_argument(
        "--ask",
        default=None,
        help="Follow-up warm cached question to run after --live (or against --repo)",
    )
    parser.add_argument(
        "--effort",
        choices=["low", "high", "max"],
        default="high",
        help="Reasoning effort for live Savant 1.4 calls (default: high)",
    )
    parser.add_argument(
        "--max-chars",
        type=int,
        default=DEFAULT_MAX_CHARS,
        help=f"Maximum packed corpus characters (default: {DEFAULT_MAX_CHARS})",
    )
    parser.add_argument(
        "--cache-dir",
        default=DEFAULT_CACHE_DIR,
        help="Clone cache directory for remote repositories",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.findings and not args.live:
        payload = load_all_findings()
        if args.json:
            _emit(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print_findings_showcase()
        return 0

    if args.live:
        if not args.repo:
            sys.stderr.write("Error: --live requires --repo <url|owner/repo|path>\n")
            return 2
        autopsy_res = run_autopsy(
            args.repo,
            max_chars=args.max_chars,
            cache_dir=args.cache_dir,
            reasoning_effort=args.effort,
        )
        output: dict[str, Any] = {"autopsy": autopsy_res}
        if args.ask:
            followup_res = ask_cached(
                args.ask,
                slug=autopsy_res["slug"],
                prompt_cache_key=autopsy_res["prompt_cache_key"],
                max_chars=args.max_chars,
                cache_dir=args.cache_dir,
                reasoning_effort="low",
            )
            output["followup"] = followup_res
        _emit(json.dumps(output, indent=2, ensure_ascii=False))
        return 0

    if args.ask and args.repo:
        followup_res = ask_cached(
            args.ask,
            repo_url_or_path=args.repo,
            max_chars=args.max_chars,
            cache_dir=args.cache_dir,
            reasoning_effort="low",
        )
        _emit(json.dumps(followup_res, indent=2, ensure_ascii=False))
        return 0

    demo_summary = run_offline_pack_demo(repo_spec=args.repo, max_chars=args.max_chars)
    if args.json:
        _emit(json.dumps(demo_summary, indent=2, ensure_ascii=False))
    else:
        _emit("=== Git Autopsy — Deterministic Packer & Prefix-Cache Demo ===")
        _emit(f"Target Repo          : {demo_summary['repo']} ({demo_summary['slug']})")
        _emit(f"HEAD SHA             : {demo_summary['head_sha']}")
        _emit(f"Prompt Cache Key     : {demo_summary['prompt_cache_key']}")
        _emit(f"Cache Key Invariant  : {demo_summary['cache_key_invariant']}")
        _emit(f"3-Msg Prefix Stable  : {demo_summary['prefix_sha256_invariant']}")
        stats = demo_summary["pack_stats"]
        _emit(
            f"Pack Stats           : {stats['prompt_tokens']:,} tokens "
            f"({stats['chars']:,} chars, {stats['head_files']} files, {stats['commits_packed']} commits)"
        )
        probe = demo_summary["offset_probe"]
        _emit(
            f"Token-Offset Bridge  : {probe['file']}:L{probe['line']} (tok={probe['file_tok_offset']}) "
            f"<-> commit {str(probe['origin_commit_sha'])[:10]} (tok={probe['commit_tok_offset']}) "
            f"=> bridged={probe['token_distance_bridged']} tokens"
        )
        pricing = demo_summary["pricing_projection_2_8m"]
        _emit(
            f"2.8M Cost Telemetry  : Cold=${pricing['cold_subq_usd']:.4f} | "
            f"Warm=${pricing['warm_subq_usd']:.4f} ({pricing['warm_cache_hit_pct']}% hit) | "
            f"Dense Baseline=${pricing['dense_baseline_usd']:.2f}"
        )
        _emit("")
        print_findings_showcase()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
