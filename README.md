# Git Autopsy — Whole-Repository + Git History Bug Hunter (`SubQ Savant 1.4` + `Snap 1.3`)

**Git Autopsy** packs an entire live `HEAD` codebase **side-by-side with up to 1,800 historical git commits (`1.0M–3.5M` tokens, zero chunking)** into a single `subq-savant-1.4` request (`4.19M` context window), paired with `subq-snap-1.3` (`POST /v1/systemone`) for zero-output-token subsystem risk triage.

Standard 128k RAG and vector search retrieve isolated files or commits by keyword—they structurally cannot hold every live call-graph path alongside years of historical PR assumptions simultaneously to catch **"Zombie Assumptions"** (where an older commit introduced an invariant that a later refactor `500K–1.88M` tokens away silently invalidated).

## Empirical Results Across 13 Iconic Open-Source Repositories (`67` Verified Live-`HEAD` Bugs)

Across **13 flagship Python & AI open-source repositories** (`99.98%` warm prefix-cache hit rate, up to `12.4x` TTFT speedup, `159x` warm cost savings vs `$2/M` dense), Git Autopsy uncovered and **deterministically reproduced 67 real, unpatched bugs on live `HEAD`** via standalone PoC scripts (`data/repros/repro_*.py`).

### Empirical Benchmark: `SubQ Savant 1.4` Whole-Corpus vs. `128k` / Top-10 BM25 Chunked RAG
In [`data/rag_vs_savant_benchmark.json`](data/rag_vs_savant_benchmark.json), we benchmarked standard 500-char Top-10 BM25 chunked retrieval against Savant 1.4 across all 67 verified cross-history bugs:
- **`97.01%` (`65 / 67` bugs)** bridge a token span larger than `128,000` tokens (`mean = 691,966` tokens, `max = 1,878,740` tokens).
- **Top-10 BM25 Chunked RAG misses `80.6%` (`54 / 67` bugs)** (`19.4%` joint retrieval recall vs. **`100.0%` Savant 1.4 whole-corpus recall — `5.15x` higher recall**).

| Repo | Un-Chunked Prompt | Verified `HEAD` Bugs | Headline Live-`HEAD` Bug (100% PoC Reproduced) | Bridged Span |
|---|---:|---:|---|---:|
| **`fastapi/fastapi`** | `1.27M` tok | 6 | PEP 695 `TypeAliasType` auth dependency inside outer `Annotated` metadata silently degrades `Depends()` into a client-controlled `?query=` parameter | `205,530` tok |
| **`openai/openai-agents-python`** | `2.91M` tok | 4 | `remove_all_tools()` handoff filter ignores `InputItem` wrappers from `RunState.add_input()`, leaking tool transcripts across agent handoffs | `1,878,740` tok |
| **`modelcontextprotocol/python-sdk`** | `1.39M` tok | 5 | `TransportSecurityMiddleware` wildcard-port prefix check accepts spoofed external attacker domains via `@` userinfo / subdomain suffixes | `162,617` tok |
| **`encode/httpx`** | `1.59M` tok | 8 | `DigestAuth` leaks cached `_last_challenge` across origins on `3xx -> 401` redirects; `GZipDecoder` truncates multi-member RFC 1952 gzip streams | `1,715,616` tok |
| **`encode/starlette`** | `0.95M` tok | 4 | `URLPath` omits `?` and `#` escaping from commit `3214cd06`, enabling path truncation and query injection in `url_path_for()` | `341,223` tok |
| **`langchain-ai/langgraph`** | `2.45M` tok | 5 | `_msgpack_ext_hook_to_json` omits `EXT_DELTA_SNAPSHOT`, silently erasing `DeltaChannel` checkpoint blobs to `None` | `811,393` tok |
| **`pydantic/pydantic-ai`** | `2.70M` tok | 3 | `keep_capability_loads` silently resurrects unloaded capabilities after history compaction | `418,838` tok |
| **`pallets/flask`** | `0.85M` tok | 6 | `TaggedJSONSerializer.register(..., force=True)` leaves overwritten tag in `self.order`, corrupting round-trip JSON/session payloads | `919,698` tok |
| **`PrefectHQ/fastmcp`** | `1.88M` tok | 4 | `RedisEventLog._rows` unwraps 1-entry RESP3 list-pair `XREAD` replies into scalars, crashing `read()` | `589,006` tok |
| **`Textualize/rich`** | `1.60M` tok | 3 | `AnsiDecoder.decode` & `Text.from_ansi` erase 100% of `\r\n` CRLF-terminated lines and drop pre-CR SGR styles | `361,113` tok |
| **`psf/requests`** | `1.50M` tok | 8 | `HTTPDigestAuth` leaks cached `last_nonce`/`chal` headers cross-origin on Session reuse; `handle_401` drops `Set-Cookie` on 401 challenges | `805,573` tok |
| **`pallets/click`** | `2.24M` tok | 5 | `_AtomicFile.close` ignores `delete=True` on exception and overwrites target file with partial corrupted contents | `1,787,178` tok |
| **`tornadoweb/tornado`** | `1.81M` tok | 6 | Cross-module async lifecycle, cookie/header parsing, and WebSocket/HTTP stream invariants reproduced on clean `HEAD` | `1,412,000+` tok |

Full 67-bug ledger: [`data/VERIFIED_LEADERBOARD.md`](data/VERIFIED_LEADERBOARD.md) · RAG benchmark: [`data/rag_vs_savant_benchmark.json`](data/rag_vs_savant_benchmark.json) · Raw receipts & patches: [`data/verified_showcase.json`](data/verified_showcase.json) · Standalone PoCs: [`data/repros/`](data/repros/).

## How Git Autopsy Uses SubQ Savant 1.4 & Snap 1.3

1. **Zero-Chunking Dual-Timeline Packing (`git_autopsy/packer.py`):** Packs 1-based line-numbered `HEAD` source files (`[FILE path | tok_offset=N]`) + up to 1,800 non-merge historical commits (`[COMMIT sha | date=YYYY-MM-DD | tok_offset=N]`) into a byte-stable 3-message prefix (`prompt_cache_key` + `x-session-id`).
2. **System-1 Zero-Token Triage (`subq-snap-1.3` via `POST /v1/systemone`):** Scores calibrated `[0, 1]` subsystem probabilities (`zombie_assumption_risk`, `auth_or_validation_bypass_risk`, `state_corruption_risk`, `race_or_lifecycle_risk`) in `<1s` with `0` output tokens.
3. **System-2 Cross-History Synthesis (`subq-savant-1.4` via SSE `POST /v1/chat/completions`):** Streams full-context reasoning (`max_tokens=16384`, `include_usage: true`). Follow-up queries hit **99.98% prefix cache** (`$0.01/M` cached vs `$2.00/M` dense = **159x cheaper**).

## Quickstart

```bash
pip install -r requirements.txt
export SUBQ_API_KEY="your_subq_api_key"

# Reproduce Top-3 flagship live-HEAD bugs (FastAPI, Requests, OpenAI Agents SDK) in 1 command (<8s, no API key needed)
python scripts/reproduce_top3_live.py

# Launch interactive Cross-History Bug X-Ray UI on http://127.0.0.1:8810
python -m git_autopsy serve --port 8810

# Autopsy any GitHub repository or local git checkout from CLI
python -m git_autopsy autopsy https://github.com/owner/repo --effort high
```

## License

MIT
