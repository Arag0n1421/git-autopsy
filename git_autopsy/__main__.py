"""CLI entrypoint for `git-autopsy` and `python -m git_autopsy`."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from .engine import _sanitize_text, ask_cached, run_autopsy
from .packer import DEFAULT_CACHE_DIR, DEFAULT_MAX_CHARS, clone_or_open, pack_repository
from .server import DEFAULT_HOST, DEFAULT_PORT, run_server

__version__ = "0.2.0"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="git-autopsy",
        description="Git Autopsy — 4M-Context Cross-History Bug Archaeology (SubQ Savant 1.4 + Snap 1.3)",
    )
    parser.add_argument("--version", action="version", version=f"git-autopsy {__version__}")
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Bind host when running server (default: {DEFAULT_HOST})")
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Bind port when running server (default: {DEFAULT_PORT})",
    )

    subparsers = parser.add_subparsers(dest="command")

    serve_p = subparsers.add_parser("serve", help="Run interactive Bug X-Ray HTTP server on 127.0.0.1:8810")
    serve_p.add_argument("--host", default=DEFAULT_HOST, help=f"Bind host (default: {DEFAULT_HOST})")
    serve_p.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Bind port (default: {DEFAULT_PORT})")

    verify_p = subparsers.add_parser("verify", help="Reproduce Top-3 flagship live-HEAD OSS bugs locally (no API key needed)")
    verify_p.add_argument("--fresh-clone", action="store_true", help="Clone fresh target checkouts from GitHub")
    verify_p.add_argument("--limit", type=int, default=3, help="Number of flagship PoC suites to run (default: 3)")

    pack_p = subparsers.add_parser("pack", help="Clone/open and pack a repository + git history deterministically")
    pack_p.add_argument("repo", nargs="?", default=None, help="GitHub URL, owner/repo shorthand, or local repo path")
    pack_p.add_argument("--repo", dest="repo_flag", default=None, help="GitHub URL, owner/repo shorthand, or local repo path")
    pack_p.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR, help="Clone cache directory")
    pack_p.add_argument("--max-chars", type=int, default=DEFAULT_MAX_CHARS, help="Max corpus characters")
    pack_p.add_argument("--out", default=None, help="Optional file path to write packed corpus text")

    autopsy_p = subparsers.add_parser("autopsy", help="Run live Savant 1.4 + Snap 1.3 repository autopsy")
    autopsy_p.add_argument("repo", nargs="?", default=None, help="GitHub URL, owner/repo shorthand, or local repo path")
    autopsy_p.add_argument("--repo", dest="repo_flag", default=None, help="GitHub URL, owner/repo shorthand, or local repo path")
    autopsy_p.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR, help="Clone cache directory")
    autopsy_p.add_argument("--max-chars", type=int, default=DEFAULT_MAX_CHARS, help="Max corpus characters")
    autopsy_p.add_argument("--effort", choices=["low", "high", "max"], default="high", help="Reasoning effort (default: high)")
    autopsy_p.add_argument("--focus", default=None, help="Optional focus instructions")
    autopsy_p.add_argument("--no-snap", action="store_true", help="Skip Snap 1.3 triage step")
    autopsy_p.add_argument("--out", default=None, help="Optional JSON output path")

    ask_p = subparsers.add_parser("ask", help="Ask a warm prefix-cached follow-up question against a repository")
    ask_p.add_argument("repo_or_slug", help="Repo URL, owner/repo, local path, or owner__repo slug")
    ask_p.add_argument("question", help="Forensic follow-up question")
    ask_p.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR, help="Clone cache directory")
    ask_p.add_argument("--max-chars", type=int, default=DEFAULT_MAX_CHARS, help="Max corpus characters")
    ask_p.add_argument("--effort", choices=["low", "high", "max"], default="low", help="Reasoning effort (default: low)")

    return parser


def _print_friendly_error(exc: Exception) -> int:
    msg = _sanitize_text(str(exc))
    if "SUBQ_API_KEY" in msg or "API key" in msg:
        sys.stderr.write(
            "[git-autopsy] Error: SUBQ_API_KEY is not configured.\n"
            "  1. Get a Subquadratic API key at https://subq.ai\n"
            "  2. Export it: export SUBQ_API_KEY=\"your_subq_api_key\" (or place it in .env)\n"
            "  Tip: You can browse all 67 verified bugs offline via `git-autopsy serve` or `git-autopsy verify`.\n"
        )
        return 2
    sys.stderr.write(f"[git-autopsy] Error: {msg}\n")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    cmd = args.command or "serve"

    try:
        if cmd == "serve":
            run_server(host=args.host, port=args.port)
            return 0

        if cmd == "verify":
            script = Path(__file__).resolve().parent.parent / "scripts" / "reproduce_top3_live.py"
            if not script.is_file():
                sys.stderr.write("[git-autopsy] Error: scripts/reproduce_top3_live.py not found in checkout.\n")
                return 1
            extra = ["--limit", str(args.limit)] + (["--fresh-clone"] if args.fresh_clone else [])
            return subprocess.call([sys.executable, str(script), *extra])

        if cmd == "pack":
            target_repo = args.repo or args.repo_flag
            if not target_repo:
                parser.error("pack requires a repository URL or path (e.g. `git-autopsy pack psf/requests`)")
            repo_dir = clone_or_open(target_repo, cache_dir=args.cache_dir)
            packed = pack_repository(repo_dir, max_chars=args.max_chars)
            if args.out:
                out_path = Path(args.out).expanduser().resolve()
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(packed.corpus_text, encoding="utf-8")
            summary = {
                "slug": packed.slug,
                "repo": packed.repo,
                "repo_url": packed.repo_url,
                "head_sha": packed.head_sha,
                "prompt_cache_key": packed.prompt_cache_key,
                "pack_stats": packed.pack_stats,
            }
            sys.stdout.write(json.dumps(summary, indent=2) + "\n")
            return 0

        if cmd == "autopsy":
            target_repo = args.repo or args.repo_flag
            if not target_repo:
                parser.error("autopsy requires a repository URL or path (e.g. `git-autopsy autopsy fastapi/fastapi`)")
            result = run_autopsy(
                target_repo,
                max_chars=args.max_chars,
                cache_dir=args.cache_dir,
                reasoning_effort=args.effort,
                focus_query=args.focus,
                run_snap=not args.no_snap,
            )
            output_json = json.dumps(result, indent=2, ensure_ascii=False)
            if args.out:
                out_path = Path(args.out).expanduser().resolve()
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(output_json + "\n", encoding="utf-8")
            sys.stdout.write(output_json + "\n")
            return 0

        if cmd == "ask":
            target = args.repo_or_slug
            is_slug = "__" in target and "/" not in target and not Path(target).exists()
            result = ask_cached(
                args.question,
                slug=target if is_slug else None,
                repo_url_or_path=None if is_slug else target,
                max_chars=args.max_chars,
                cache_dir=args.cache_dir,
                reasoning_effort=args.effort,
            )
            sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
            return 0
    except Exception as exc:
        return _print_friendly_error(exc)

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
