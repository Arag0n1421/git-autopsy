"""CLI entrypoint for `python -m git_autopsy`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import ask_cached, run_autopsy
from .packer import DEFAULT_CACHE_DIR, DEFAULT_MAX_CHARS, clone_or_open, pack_repository
from .server import DEFAULT_HOST, DEFAULT_PORT, run_server


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="git_autopsy",
        description="Git Autopsy — 4M-Context Cross-History Bug Archaeology (SubQ Savant 1.4 + Snap 1.3)",
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Bind host when running server (default: {DEFAULT_HOST})")
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Bind port when running server (default: {DEFAULT_PORT})",
    )

    subparsers = parser.add_subparsers(dest="command")

    serve_p = subparsers.add_parser("serve", help="Run threaded HTTP server on 127.0.0.1:8810")
    serve_p.add_argument("--host", default=DEFAULT_HOST, help=f"Bind host (default: {DEFAULT_HOST})")
    serve_p.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Bind port (default: {DEFAULT_PORT})")

    pack_p = subparsers.add_parser("pack", help="Clone/open and pack a repository deterministically")
    pack_p.add_argument("repo", help="GitHub URL, owner/repo shorthand, or local repo path")
    pack_p.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR, help="Clone cache directory")
    pack_p.add_argument("--max-chars", type=int, default=DEFAULT_MAX_CHARS, help="Max corpus characters")
    pack_p.add_argument("--out", default=None, help="Optional file path to write packed corpus text")

    autopsy_p = subparsers.add_parser("autopsy", help="Run live Savant 1.4 + Snap 1.3 repository autopsy")
    autopsy_p.add_argument("repo", help="GitHub URL, owner/repo shorthand, or local repo path")
    autopsy_p.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR, help="Clone cache directory")
    autopsy_p.add_argument("--max-chars", type=int, default=DEFAULT_MAX_CHARS, help="Max corpus characters")
    autopsy_p.add_argument("--effort", choices=["low", "high", "max"], default="high", help="Reasoning effort")
    autopsy_p.add_argument("--focus", default=None, help="Optional focus instructions")
    autopsy_p.add_argument("--no-snap", action="store_true", help="Skip Snap 1.3 triage step")
    autopsy_p.add_argument("--out", default=None, help="Optional JSON output path")

    ask_p = subparsers.add_parser("ask", help="Ask a warm cached follow-up question against a repository")
    ask_p.add_argument("repo_or_slug", help="Repo URL, owner/repo, local path, or owner__repo slug")
    ask_p.add_argument("question", help="Forensic follow-up question")
    ask_p.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR, help="Clone cache directory")
    ask_p.add_argument("--max-chars", type=int, default=DEFAULT_MAX_CHARS, help="Max corpus characters")
    ask_p.add_argument("--effort", choices=["low", "high", "max"], default="low", help="Reasoning effort")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    cmd = args.command or "serve"

    if cmd == "serve":
        run_server(host=args.host, port=args.port)
        return 0

    if cmd == "pack":
        repo_dir = clone_or_open(args.repo, cache_dir=args.cache_dir)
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
        result = run_autopsy(
            args.repo,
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

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
