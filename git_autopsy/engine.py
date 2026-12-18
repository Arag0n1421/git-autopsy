"""SubQ Savant 1.4 (4M-context SSE) + Snap 1.3 (/v1/systemone) forensic engine."""

from __future__ import annotations

import json
import os
import re
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable

import httpx

from .packer import (
    DEFAULT_CACHE_DIR,
    DEFAULT_MAX_CHARS,
    PackedRepository,
    clone_or_open,
    pack_repository,
    parse_repo_identity,
)

DEFAULT_BASE_URL = "https://api.subq.ai/v1"
SAVANT_MODEL = "subq-savant-1.4"
SNAP_MODEL = "subq-snap-1.3"

VALID_REASONING_EFFORTS = frozenset({"low", "high", "max"})
RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504, 520, 522, 524})

# Pricing constants ($ per 1M tokens) from SHARED_SAVANT_SPEC.md
PRICE_UNCACHED_INPUT_PER_M = 0.10
PRICE_CACHED_INPUT_PER_M = 0.01
PRICE_OUTPUT_PER_M = 0.50
PRICE_DENSE_BASELINE_INPUT_PER_M = 2.00

SAVANT_TIMEOUT = httpx.Timeout(connect=30.0, write=180.0, read=420.0, pool=30.0)
SNAP_TIMEOUT = httpx.Timeout(connect=15.0, write=30.0, read=60.0, pool=15.0)

# Byte-identical prefix messages [system_msg, corpus_user_msg, ack_assistant_msg].
# NEVER inject timestamps or per-query strings into these 3 messages so warm prefix
# cache hits achieve 99.9%+ cached tokens on SubQ Savant 1.4.
SYSTEM_PROMPT = (
    "You are Git Autopsy, a forensic software archaeology engine running on a 4,194,304-token "
    "context window. You simultaneously hold the target repository's complete HEAD source tree "
    "(with 1-based line numbers and `[FILE path | tok_offset=N]` headers) and up to 1,800 "
    "historical git commits (with `[COMMIT sha | date=YYYY-MM-DD | tok_offset=N]` headers).\n"
    "Rules:\n"
    "1. Cite ONLY exact file paths, line ranges, commit 40-char SHAs, dates, and `tok_offset` "
    "integers that literally appear in `<REPOSITORY_CORPUS>`.\n"
    "2. Prioritize true cross-history defects still live on HEAD: zombie assumptions where an "
    "invariant changed in one commit while distant callers kept the old contract, silent state "
    "corruption, auth/validation bypasses, and race/lifecycle bugs.\n"
    "3. Never fabricate identifiers, quotes, diffs, or commit hashes."
)

ACK_ASSISTANT_MESSAGE = (
    "Repository corpus indexed in working memory (HEAD source files with line numbers and "
    "historical git commits with token offsets). Ready for forensic analysis."
)

DEFAULT_SNAP_QUESTIONS: dict[str, str] = {
    "zombie_assumption_risk": (
        "Based on the repository structure and commit history summary, is there likely a live "
        "zombie-assumption bug where a contract or invariant changed in git history without "
        "updating all distant callers on HEAD?"
    ),
    "state_corruption_risk": (
        "Is there a credible risk of silent state, cache, or serialization corruption in the "
        "live HEAD codebase?"
    ),
    "auth_or_validation_bypass_risk": (
        "Is there a credible risk of an authentication, permission, boundary, or input-validation "
        "bypass on HEAD?"
    ),
    "race_or_lifecycle_risk": (
        "Is there a credible risk of a concurrency race, resource leak, or lifecycle teardown "
        "defect on HEAD?"
    ),
}

DEFAULT_AUTOPSY_QUERY = """Perform a deep cross-history forensic autopsy of this repository.
Identify the highest-severity **real, live bugs on HEAD** whose root cause requires bridging a historical git commit (`[COMMIT sha | date=... | tok_offset=...]`) to live HEAD code (`[FILE path | tok_offset=...]`) separated across the repository corpus.

Return STRICT JSON (no markdown commentary outside the JSON block) matching this exact schema:
{
  "verified_bugs": [
    {
      "id": "BUG-1",
      "title": "Short crisp bug title",
      "severity": "critical | high | medium",
      "category": "zombie_assumption | state_corruption | auth_or_validation_bypass | race_or_lifecycle",
      "why_rag_missed_it": "1-2 sentences explaining why 128k context or chunked RAG misses the cross-history causal link",
      "token_distance_bridged": 1500000,
      "origin_commit": {
        "sha": "<exact 40-char sha from [COMMIT ...]>",
        "date": "YYYY-MM-DD",
        "subject": "Exact commit subject",
        "tok_offset": 0,
        "excerpt": "Verbatim diff/code excerpt from that commit"
      },
      "live_bug": {
        "file": "exact/path/from/FILE_header.py",
        "lines": "120-148",
        "tok_offset": 0,
        "code_excerpt": "Verbatim code excerpt from HEAD"
      },
      "fix_patch": "Unified diff patch (`--- a/...` / `+++ b/...`) cleanly fixing the bug on HEAD"
    }
  ]
}"""

_PACKAGE_ROOT = Path(__file__).resolve().parent.parent
_FINDINGS_DIR = _PACKAGE_ROOT / "data" / "findings"

# Bounded in-process LRU cache of packed corpora for instant follow-up `/api/ask` queries.
_SESSION_LOCK = threading.Lock()
_WARM_PACKS_BY_KEY: OrderedDict[str, PackedRepository] = OrderedDict()
_SLUG_TO_KEY: dict[str, str] = {}
_MAX_WARM_SESSIONS = 3


def _sanitize_text(msg: str) -> str:
    """Ensure errors/logs never expose local user home paths or API credentials."""
    out = msg
    home = str(Path.home())
    if home:
        out = out.replace(home, "~")
    raw_key = os.environ.get("SUBQ_API_KEY", "").strip()
    if raw_key and len(raw_key) >= 8:
        out = out.replace(raw_key, "[REDACTED]")
    return out


def _read_dotenv_key(env_path: Path, target_key: str) -> str | None:
    if not env_path.is_file():
        return None
    try:
        content = env_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.strip() != target_key:
            continue
        val = v.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        elif " #" in val:
            val = val.split(" #", 1)[0].strip()
        if val:
            return val
    return None


def resolve_api_key(explicit_key: str | None = None) -> str:
    """Resolve SUBQ_API_KEY from explicit arg, environment, or ~/.hermes/.env without logging it."""
    if explicit_key and explicit_key.strip():
        return explicit_key.strip()
    env_val = os.environ.get("SUBQ_API_KEY", "").strip()
    if env_val:
        return env_val
    hermes_env = Path.home() / ".hermes" / ".env"
    file_val = _read_dotenv_key(hermes_env, "SUBQ_API_KEY")
    if file_val:
        return file_val
    raise RuntimeError("SUBQ_API_KEY is not configured in environment or ~/.hermes/.env")


def build_prefix_messages(
    corpus_text: str,
    *,
    system_prompt: str = SYSTEM_PROMPT,
) -> list[dict[str, str]]:
    """Construct the byte-identical 3-message prefix pinned by `prompt_cache_key`."""
    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": f"<REPOSITORY_CORPUS>\n{corpus_text}\n</REPOSITORY_CORPUS>"},
        {"role": "assistant", "content": ACK_ASSISTANT_MESSAGE},
    ]


def compute_cost_telemetry(
    usage: dict[str, Any] | None,
    *,
    ttft_ms: float | None,
    total_ms: float,
) -> dict[str, Any]:
    """Compute token usage, cache hit ratio, and SubQ vs dense cost telemetry."""
    u = usage or {}
    prompt_tokens = int(u.get("prompt_tokens") or 0)
    completion_tokens = int(u.get("completion_tokens") or 0)

    prompt_details = u.get("prompt_tokens_details") or {}
    cached_tokens = int(
        prompt_details.get("cached_tokens")
        or u.get("cached_tokens")
        or u.get("prompt_cache_hit_tokens")
        or 0
    )
    cached_tokens = max(0, min(prompt_tokens, cached_tokens))
    uncached_tokens = max(0, prompt_tokens - cached_tokens)

    comp_details = u.get("completion_tokens_details") or {}
    reasoning_tokens = int(comp_details.get("reasoning_tokens") or u.get("reasoning_tokens") or 0)

    subq_cost = (
        uncached_tokens * PRICE_UNCACHED_INPUT_PER_M
        + cached_tokens * PRICE_CACHED_INPUT_PER_M
        + completion_tokens * PRICE_OUTPUT_PER_M
    ) / 1_000_000.0
    dense_cost = (prompt_tokens * PRICE_DENSE_BASELINE_INPUT_PER_M) / 1_000_000.0
    cache_hit_pct = round((cached_tokens / prompt_tokens) * 100.0, 2) if prompt_tokens > 0 else 0.0

    resolved_ttft = round(ttft_ms if ttft_ms is not None else total_ms, 1)
    return {
        "prompt_tokens": prompt_tokens,
        "cached_tokens": cached_tokens,
        "uncached_tokens": uncached_tokens,
        "completion_tokens": completion_tokens,
        "reasoning_tokens": reasoning_tokens,
        "cache_hit_pct": cache_hit_pct,
        "ttft_ms": resolved_ttft,
        "total_ms": round(total_ms, 1),
        "subq_cost_usd": round(subq_cost, 6),
        "dense_cost_usd": round(dense_cost, 6),
    }


def stream_savant(
    messages: list[dict[str, str]],
    *,
    prompt_cache_key: str | None = None,
    reasoning_effort: str = "high",
    max_tokens: int = 16384,
    model: str = SAVANT_MODEL,
    on_chunk: Callable[[dict[str, Any]], None] | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    max_retries: int = 5,
) -> dict[str, Any]:
    """Stream a chat completion from `subq-savant-1.4` over SSE with prefix-cache pinning.

    Invariants enforced:
    - `temperature` is completely omitted (Savant 1.4 pins temperature=1 server-side).
    - `max_tokens` defaults to 16384 so reasoning + output never clip on 2M-3.6M prompts.
    - `prompt_cache_key` is sent in both JSON body and `x-session-id` HTTP header.
    - Retries up to 5 times with `15 * (attempt + 1)`s backoff on HTTP 429/5xx or timeouts.
    """
    if reasoning_effort not in VALID_REASONING_EFFORTS:
        raise ValueError(
            f"Invalid reasoning_effort={reasoning_effort!r}; expected one of {sorted(VALID_REASONING_EFFORTS)}"
        )

    token = resolve_api_key(api_key)
    endpoint = f"{(base_url or os.environ.get('SUBQ_BASE_URL') or DEFAULT_BASE_URL).rstrip('/')}/chat/completions"

    headers: dict[str, str] = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "text/event-stream",
    }
    if prompt_cache_key:
        headers["x-session-id"] = prompt_cache_key

    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "max_tokens": int(max_tokens),
        "reasoning_effort": reasoning_effort,
        "stream": True,
        "stream_options": {"include_usage": True},
    }
    if prompt_cache_key:
        payload["prompt_cache_key"] = prompt_cache_key

    # Explicit assertion guarding the SubQ Savant 1.4 temperature invariant.
    assert "temperature" not in payload

    last_error: Exception | None = None

    for attempt in range(max_retries + 1):
        t0 = time.perf_counter()
        ttft_ms: float | None = None
        content_parts: list[str] = []
        reasoning_parts: list[str] = []
        usage_data: dict[str, Any] | None = None
        finish_reason: str | None = None

        try:
            with httpx.Client(timeout=SAVANT_TIMEOUT) as client:
                with client.stream("POST", endpoint, headers=headers, json=payload) as resp:
                    if resp.status_code >= 400:
                        err_body = resp.read().decode("utf-8", errors="replace")[:800]
                        if (
                            resp.status_code in RETRYABLE_STATUS_CODES or 500 <= resp.status_code < 600
                        ) and attempt < max_retries:
                            sleep_s = 15 * (attempt + 1)
                            time.sleep(sleep_s)
                            continue
                        raise RuntimeError(
                            _sanitize_text(
                                f"SubQ Savant HTTP {resp.status_code}: {err_body}"
                            )
                        )

                    for raw_line in resp.iter_lines():
                        if not raw_line:
                            continue
                        line = raw_line.strip()
                        if not line or line.startswith(":"):
                            continue
                        if not line.startswith("data:"):
                            continue
                        data_str = line[5:].strip()
                        if data_str == "[DONE]":
                            break

                        try:
                            chunk = json.loads(data_str)
                        except json.JSONDecodeError:
                            continue

                        if isinstance(chunk.get("error"), dict):
                            err_msg = str(chunk["error"].get("message") or chunk["error"])
                            raise RuntimeError(_sanitize_text(f"SubQ SSE stream error: {err_msg}"))

                        choices = chunk.get("choices")
                        if isinstance(choices, list) and choices:
                            choice0 = choices[0] or {}
                            if choice0.get("finish_reason"):
                                finish_reason = str(choice0["finish_reason"])
                            delta = choice0.get("delta") or {}
                            reasoning_piece = (
                                delta.get("reasoning_content")
                                or delta.get("reasoning")
                                or ""
                            )
                            content_piece = delta.get("content") or ""

                            if (content_piece or reasoning_piece) and ttft_ms is None:
                                ttft_ms = (time.perf_counter() - t0) * 1000.0

                            if reasoning_piece:
                                reasoning_parts.append(reasoning_piece)
                            if content_piece:
                                content_parts.append(content_piece)

                            if on_chunk is not None and (content_piece or reasoning_piece):
                                on_chunk(
                                    {
                                        "type": "delta",
                                        "content": content_piece,
                                        "reasoning": reasoning_piece,
                                        "ttft_ms": round(ttft_ms, 1) if ttft_ms is not None else None,
                                    }
                                )

                        if isinstance(chunk.get("usage"), dict):
                            usage_data = chunk["usage"]

            total_ms = (time.perf_counter() - t0) * 1000.0
            telemetry = compute_cost_telemetry(usage_data, ttft_ms=ttft_ms, total_ms=total_ms)
            return {
                "content": "".join(content_parts),
                "reasoning": "".join(reasoning_parts),
                "finish_reason": finish_reason,
                "usage": usage_data or {},
                "telemetry": telemetry,
                "prompt_cache_key": prompt_cache_key,
                "model": model,
            }

        except (httpx.TimeoutException, httpx.TransportError) as exc:
            last_error = exc
            if attempt < max_retries:
                sleep_s = 15 * (attempt + 1)
                time.sleep(sleep_s)
                continue
            raise RuntimeError(
                _sanitize_text(f"SubQ Savant stream failed after {max_retries + 1} attempts: {exc}")
            ) from exc

    raise RuntimeError(
        _sanitize_text(f"SubQ Savant exhausted retries: {last_error}")
    )


def triage_snap(
    state: dict[str, Any] | str,
    questions: dict[str, Any] | None = None,
    *,
    model: str = SNAP_MODEL,
    api_key: str | None = None,
    base_url: str | None = None,
    max_retries: int = 5,
) -> dict[str, float]:
    """Query `subq-snap-1.3` (`POST /v1/systemone`) for <1s calibrated `[0.0, 1.0]` probabilities."""
    token = resolve_api_key(api_key)
    endpoint = f"{(base_url or os.environ.get('SUBQ_BASE_URL') or DEFAULT_BASE_URL).rstrip('/')}/systemone"

    raw_questions = questions if questions is not None else DEFAULT_SNAP_QUESTIONS
    formatted_questions: dict[str, dict[str, Any]] = {}
    for key, spec in raw_questions.items():
        if isinstance(spec, str):
            formatted_questions[key] = {"type": "noul", "instructions": spec}
        elif isinstance(spec, dict):
            q_copy = dict(spec)
            q_copy.setdefault("type", "noul")
            formatted_questions[key] = q_copy
        else:
            raise ValueError(f"Unsupported Snap question format for key={key!r}: {type(spec).__name__}")

    payload = {
        "model": model,
        "state": state,
        "questions": formatted_questions,
    }
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    last_error: Exception | None = None
    for attempt in range(max_retries + 1):
        try:
            with httpx.Client(timeout=SNAP_TIMEOUT) as client:
                resp = client.post(endpoint, headers=headers, json=payload)
                if resp.status_code >= 400:
                    err_body = resp.text[:600]
                    if (
                        resp.status_code in RETRYABLE_STATUS_CODES or 500 <= resp.status_code < 600
                    ) and attempt < max_retries:
                        time.sleep(15 * (attempt + 1))
                        continue
                    raise RuntimeError(
                        _sanitize_text(f"SubQ Snap HTTP {resp.status_code}: {err_body}")
                    )
                resp_json = resp.json()

            answers = resp_json.get("answers") or {}
            probabilities: dict[str, float] = {}
            for key in formatted_questions:
                ans_obj = answers.get(key)
                if isinstance(ans_obj, dict) and "noul" in ans_obj:
                    val = float(ans_obj["noul"])
                elif isinstance(ans_obj, (int, float)):
                    val = float(ans_obj)
                else:
                    raise KeyError(f"Missing 'noul' probability for question {key!r} in Snap response")
                probabilities[key] = round(max(0.0, min(1.0, val)), 4)
            return probabilities

        except (httpx.TimeoutException, httpx.TransportError) as exc:
            last_error = exc
            if attempt < max_retries:
                time.sleep(15 * (attempt + 1))
                continue
            raise RuntimeError(
                _sanitize_text(f"SubQ Snap request failed after {max_retries + 1} attempts: {exc}")
            ) from exc

    raise RuntimeError(_sanitize_text(f"SubQ Snap exhausted retries: {last_error}"))


def _register_warm_pack(packed: PackedRepository) -> None:
    with _SESSION_LOCK:
        key = packed.prompt_cache_key
        if key in _WARM_PACKS_BY_KEY:
            _WARM_PACKS_BY_KEY.move_to_end(key)
        _WARM_PACKS_BY_KEY[key] = packed
        _SLUG_TO_KEY[packed.slug] = key
        _SLUG_TO_KEY[packed.repo] = key
        while len(_WARM_PACKS_BY_KEY) > _MAX_WARM_SESSIONS:
            evicted_key, _ = _WARM_PACKS_BY_KEY.popitem(last=False)
            stale_aliases = [alias for alias, mapped in _SLUG_TO_KEY.items() if mapped == evicted_key]
            for alias in stale_aliases:
                _SLUG_TO_KEY.pop(alias, None)


def _lookup_warm_pack(identifier: str | None) -> PackedRepository | None:
    if not identifier:
        return None
    ident = identifier.strip()
    with _SESSION_LOCK:
        if ident in _WARM_PACKS_BY_KEY:
            _WARM_PACKS_BY_KEY.move_to_end(ident)
            return _WARM_PACKS_BY_KEY[ident]
        mapped_key = _SLUG_TO_KEY.get(ident)
        if mapped_key and mapped_key in _WARM_PACKS_BY_KEY:
            _WARM_PACKS_BY_KEY.move_to_end(mapped_key)
            return _WARM_PACKS_BY_KEY[mapped_key]
    return None


def _build_snap_state_summary(packed: PackedRepository) -> dict[str, Any]:
    """Build a compact structural + commit-churn digest for <1s `triage_snap` scoring."""
    top_files = list(packed.file_offsets.keys())[:120]
    risky_keywords = ("fix", "revert", "race", "lock", "auth", "token", "cache", "state", "bug", "compat")
    flagged_commits: list[dict[str, Any]] = []
    recent_commits: list[dict[str, Any]] = []

    for idx, (sha, info) in enumerate(packed.commit_offsets.items()):
        entry = {
            "sha": sha[:12],
            "date": info.get("date", ""),
            "subject": str(info.get("subject", ""))[:140],
        }
        if idx < 30:
            recent_commits.append(entry)
        subj_lower = entry["subject"].lower()
        if len(flagged_commits) < 50 and any(kw in subj_lower for kw in risky_keywords):
            flagged_commits.append(entry)

    return {
        "repo": packed.repo,
        "head_sha": packed.head_sha,
        "pack_stats": packed.pack_stats,
        "sample_source_files": top_files,
        "recent_commits": recent_commits,
        "high_signal_historical_commits": flagged_commits,
    }


def _extract_json_object(raw_text: str) -> dict[str, Any] | None:
    """Extract structured JSON findings from model output (fenced or bare JSON)."""
    text = raw_text.strip()
    if not text:
        return None

    fence_matches = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
    candidates = list(fence_matches)

    first_brace = text.find("{")
    last_brace = text.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        candidates.append(text[first_brace : last_brace + 1])

    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue
    return None


def _enrich_bug_offsets(bugs: list[dict[str, Any]], packed: PackedRepository) -> list[dict[str, Any]]:
    """Backfill/verify exact `tok_offset` and `token_distance_bridged` from `PackedRepository`."""
    enriched: list[dict[str, Any]] = []
    for idx, raw_bug in enumerate(bugs, start=1):
        if not isinstance(raw_bug, dict):
            continue
        bug = dict(raw_bug)
        bug.setdefault("id", f"BUG-{idx}")

        live = dict(bug.get("live_bug") or {})
        origin = dict(bug.get("origin_commit") or {})

        file_path = str(live.get("file") or "").strip()
        lines_str = live.get("lines")
        if file_path:
            exact_file_off = packed.get_file_offset(file_path, line=lines_str)
            if exact_file_off is not None:
                live["tok_offset"] = exact_file_off

        commit_sha = str(origin.get("sha") or "").strip()
        if commit_sha:
            c_info = packed.get_commit_info(commit_sha)
            if c_info is not None:
                origin["sha"] = c_info["sha"]
                origin.setdefault("date", c_info["date"])
                origin.setdefault("subject", c_info["subject"])
                origin["tok_offset"] = c_info["tok_offset"]

        if isinstance(live.get("tok_offset"), int) and isinstance(origin.get("tok_offset"), int):
            bug["token_distance_bridged"] = abs(int(origin["tok_offset"]) - int(live["tok_offset"]))

        bug["live_bug"] = live
        bug["origin_commit"] = origin
        enriched.append(bug)
    return enriched


def run_autopsy(
    repo_url_or_path: str | Path | PackedRepository,
    *,
    max_chars: int = DEFAULT_MAX_CHARS,
    cache_dir: str | Path = DEFAULT_CACHE_DIR,
    reasoning_effort: str = "high",
    focus_query: str | None = None,
    run_snap: bool = True,
    snap_questions: dict[str, Any] | None = None,
    on_chunk: Callable[[dict[str, Any]], None] | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
) -> dict[str, Any]:
    """Clone/open + pack a repository, run Snap 1.3 triage, and stream a Savant 1.4 autopsy."""
    if isinstance(repo_url_or_path, PackedRepository):
        packed = repo_url_or_path
    else:
        if on_chunk is not None:
            on_chunk({"type": "stage", "stage": "cloning", "target": str(repo_url_or_path)})
        repo_dir = clone_or_open(repo_url_or_path, cache_dir=cache_dir)
        if on_chunk is not None:
            on_chunk({"type": "stage", "stage": "packing", "repo_dir": repo_dir.name})
        packed = pack_repository(repo_dir, max_chars=max_chars)

    _register_warm_pack(packed)

    snap_triage: dict[str, float] = {}
    if run_snap:
        if on_chunk is not None:
            on_chunk({"type": "stage", "stage": "snap_triage", "slug": packed.slug})
        try:
            snap_state = _build_snap_state_summary(packed)
            snap_triage = triage_snap(
                snap_state,
                snap_questions,
                api_key=api_key,
                base_url=base_url,
            )
        except Exception as exc:
            # Degrade gracefully if systemone triage fails so full Savant autopsy still completes.
            if on_chunk is not None:
                on_chunk({"type": "snap_warning", "message": _sanitize_text(str(exc))})

    query_text = DEFAULT_AUTOPSY_QUERY
    if focus_query and focus_query.strip():
        query_text = f"{DEFAULT_AUTOPSY_QUERY}\n\nAdditional operator focus:\n{focus_query.strip()}"

    messages = [
        *build_prefix_messages(packed.corpus_text),
        {"role": "user", "content": query_text},
    ]

    if on_chunk is not None:
        on_chunk(
            {
                "type": "stage",
                "stage": "savant_stream",
                "slug": packed.slug,
                "prompt_cache_key": packed.prompt_cache_key,
                "pack_stats": packed.pack_stats,
            }
        )

    savant_res = stream_savant(
        messages,
        prompt_cache_key=packed.prompt_cache_key,
        reasoning_effort=reasoning_effort,
        max_tokens=16384,
        on_chunk=on_chunk,
        api_key=api_key,
        base_url=base_url,
    )

    parsed_obj = _extract_json_object(savant_res["content"])
    raw_bugs = (parsed_obj or {}).get("verified_bugs")
    verified_bugs = (
        _enrich_bug_offsets(raw_bugs, packed)
        if isinstance(raw_bugs, list)
        else []
    )

    telemetry = savant_res["telemetry"]
    is_warm = telemetry.get("cache_hit_pct", 0.0) >= 50.0

    return {
        "slug": packed.slug,
        "repo": packed.repo,
        "repo_url": packed.repo_url,
        "head_sha": packed.head_sha,
        "prompt_cache_key": packed.prompt_cache_key,
        "pack_stats": packed.pack_stats,
        "telemetry": telemetry,
        "telemetry_cold": {} if is_warm else telemetry,
        "telemetry_warm": telemetry if is_warm else {},
        "snap_triage": snap_triage,
        "verified_bugs": verified_bugs,
        "raw_response": savant_res["content"],
        "reasoning": savant_res["reasoning"],
    }


def _resolve_packed_for_followup(
    *,
    packed: PackedRepository | None,
    prompt_cache_key: str | None,
    slug: str | None,
    repo_url_or_path: str | Path | None,
    max_chars: int,
    cache_dir: str | Path,
) -> PackedRepository:
    if isinstance(packed, PackedRepository):
        _register_warm_pack(packed)
        return packed

    for candidate in (prompt_cache_key, slug, str(repo_url_or_path) if repo_url_or_path else None):
        warm = _lookup_warm_pack(candidate)
        if warm is not None:
            return warm

    target_spec: str | Path | None = repo_url_or_path

    # Resolve slug via saved `data/findings/<slug>.json` or existing `_savant_targets/<slug>` clone.
    if target_spec is None and slug:
        clean_slug = slug.strip()
        if "/" in clean_slug and "__" not in clean_slug:
            clean_slug, _, _ = parse_repo_identity(clean_slug)
        finding_file = _FINDINGS_DIR / f"{clean_slug}.json"
        if finding_file.is_file():
            try:
                fdata = json.loads(finding_file.read_text(encoding="utf-8"))
                target_spec = fdata.get("repo_url") or fdata.get("repo")
            except (OSError, json.JSONDecodeError):
                pass
        if target_spec is None:
            cached_clone = Path(cache_dir).expanduser().resolve() / clean_slug
            if cached_clone.is_dir():
                target_spec = cached_clone
            elif "__" in clean_slug:
                owner, repo_name = clean_slug.split("__", 1)
                target_spec = f"{owner}/{repo_name}"

    if target_spec is None:
        raise ValueError(
            "Provide `packed`, `repo_url_or_path`, `slug`, or a warm `prompt_cache_key` for ask_cached()"
        )

    repo_dir = clone_or_open(target_spec, cache_dir=cache_dir)
    repacked = pack_repository(repo_dir, max_chars=max_chars)
    _register_warm_pack(repacked)
    return repacked


def ask_cached(
    question: str,
    *,
    packed: PackedRepository | None = None,
    repo_url_or_path: str | Path | None = None,
    slug: str | None = None,
    prompt_cache_key: str | None = None,
    max_chars: int = DEFAULT_MAX_CHARS,
    cache_dir: str | Path = DEFAULT_CACHE_DIR,
    reasoning_effort: str = "low",
    max_tokens: int = 16384,
    on_chunk: Callable[[dict[str, Any]], None] | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
) -> dict[str, Any]:
    """Ask a warm follow-up question against the byte-identical cached repository prefix."""
    clean_q = (question or "").strip()
    if not clean_q:
        raise ValueError("question must be non-empty")

    resolved_pack = _resolve_packed_for_followup(
        packed=packed,
        prompt_cache_key=prompt_cache_key,
        slug=slug,
        repo_url_or_path=repo_url_or_path,
        max_chars=max_chars,
        cache_dir=cache_dir,
    )

    active_cache_key = prompt_cache_key or resolved_pack.prompt_cache_key
    messages = [
        *build_prefix_messages(resolved_pack.corpus_text),
        {"role": "user", "content": clean_q},
    ]

    savant_res = stream_savant(
        messages,
        prompt_cache_key=active_cache_key,
        reasoning_effort=reasoning_effort,
        max_tokens=max_tokens,
        on_chunk=on_chunk,
        api_key=api_key,
        base_url=base_url,
    )

    return {
        "slug": resolved_pack.slug,
        "repo": resolved_pack.repo,
        "repo_url": resolved_pack.repo_url,
        "head_sha": resolved_pack.head_sha,
        "prompt_cache_key": active_cache_key,
        "pack_stats": resolved_pack.pack_stats,
        "question": clean_q,
        "answer": savant_res["content"],
        "reasoning": savant_res["reasoning"],
        "telemetry": savant_res["telemetry"],
    }
