"""Git Autopsy — 4M-Context Cross-History Bug Archaeology on SubQ Savant 1.4 + Snap 1.3."""

from __future__ import annotations

from .engine import (
    SAVANT_MODEL,
    SNAP_MODEL,
    ask_cached,
    build_prefix_messages,
    compute_cost_telemetry,
    resolve_api_key,
    run_autopsy,
    stream_savant,
    triage_snap,
)
from .packer import (
    DEFAULT_CACHE_DIR,
    DEFAULT_MAX_CHARS,
    PackedRepository,
    clone_or_open,
    compute_token_distance,
    estimate_tokens,
    lookup_commit_tok_offset,
    lookup_file_tok_offset,
    pack_repository,
    parse_repo_identity,
)
from .server import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    create_server,
    load_all_findings,
    run_server,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "DEFAULT_CACHE_DIR",
    "DEFAULT_HOST",
    "DEFAULT_MAX_CHARS",
    "DEFAULT_PORT",
    "SAVANT_MODEL",
    "SNAP_MODEL",
    "PackedRepository",
    "ask_cached",
    "build_prefix_messages",
    "clone_or_open",
    "compute_cost_telemetry",
    "compute_token_distance",
    "create_server",
    "estimate_tokens",
    "load_all_findings",
    "lookup_commit_tok_offset",
    "lookup_file_tok_offset",
    "pack_repository",
    "parse_repo_identity",
    "resolve_api_key",
    "run_autopsy",
    "run_server",
    "stream_savant",
    "triage_snap",
]
