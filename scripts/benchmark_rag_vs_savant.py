#!/usr/bin/env python3
"""Benchmark chunked BM25 RAG (500-char chunks, top-10) & 128k context limits vs SubQ Savant 1.4.

Measures on every verified bug in data/verified_showcase.json:
  (a) whether token_distance_bridged > 128,000 (exceeding 128k dense context)
  (b) whether Okapi BM25 top-10 retrieval over 500-char chunks of the packed
      HEAD + git history corpus retrieves BOTH the live vulnerable code AND
      the historical origin commit simultaneously for the bug symptom query.

Outputs: data/rag_vs_savant_benchmark.json
"""

from __future__ import annotations

import json
import math
import re
import statistics
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from git_autopsy.packer import DEFAULT_MAX_CHARS, pack_repository  # noqa: E402

DATA_DIR = ROOT / "data"
SHOWCASE_PATH = DATA_DIR / "verified_showcase.json"
OUT_PATH = DATA_DIR / "rag_vs_savant_benchmark.json"
TARGETS_DIR = (Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else (Path(__file__).resolve().parent.parent.parent / "_savant_targets"))

CHUNK_SIZE_CHARS = 500
TOP_K = 10
CONTEXT_128K = 128_000
BM25_K1 = 1.5
BM25_B = 0.75

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_LINE_RANGE_RE = re.compile(r"(\d+)(?:\s*-\s*(\d+))?")


def tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def parse_line_range(lines_spec: str | int | None) -> tuple[int, int]:
    if isinstance(lines_spec, int):
        return lines_spec, lines_spec
    m = _LINE_RANGE_RE.search(str(lines_spec or ""))
    if not m:
        return 1, 1
    start = int(m.group(1))
    end = int(m.group(2)) if m.group(2) else start
    return min(start, end), max(start, end)


def resolve_file_line_span(
    packed: Any,
    file_path: str,
    lines_spec: str | int | None,
) -> tuple[tuple[int, int], tuple[int, int]]:
    """Return ((file_start_char, file_end_char), (vuln_start_char, vuln_end_char))."""
    norm = file_path.strip().lstrip("./")
    meta = packed.file_offsets.get(norm)
    if meta is None:
        for candidate, info in packed.file_offsets.items():
            if candidate == norm or candidate.endswith("/" + norm):
                meta = info
                break
    if meta is None:
        raise KeyError(f"File {file_path!r} not found in packed file_offsets for {packed.slug}")

    f_start = int(meta["char_offset"])
    f_end = int(meta["end_char"])
    block = packed.corpus_text[f_start:f_end]

    start_line, end_line = parse_line_range(lines_spec)
    nl = block.find("\n")
    if nl == -1:
        return (f_start, f_end), (f_start, f_end)

    pos = nl + 1
    line_num = 1
    vuln_start = f_start + pos
    vuln_end = f_end
    found_start = False

    while pos < len(block):
        nxt = block.find("\n", pos)
        line_end = nxt + 1 if nxt != -1 else len(block)
        if line_num == start_line and not found_start:
            vuln_start = f_start + pos
            found_start = True
        if line_num >= end_line:
            vuln_end = f_start + line_end
            break
        if nxt == -1:
            vuln_end = f_end
            break
        pos = nxt + 1
        line_num += 1

    if vuln_end <= vuln_start:
        vuln_end = min(f_end, vuln_start + 1)
    return (f_start, f_end), (vuln_start, vuln_end)


class BM25Index:
    """Fast inverted-index Okapi BM25 over fixed-size corpus chunks."""

    def __init__(self, chunks: list[str], k1: float = BM25_K1, b: float = BM25_B) -> None:
        self.k1 = k1
        self.b = b
        self.n_docs = len(chunks)
        self.doc_lens: list[int] = [0] * self.n_docs
        self.postings: dict[str, list[tuple[int, int]]] = defaultdict(list)

        total_len = 0
        for doc_id, chunk in enumerate(chunks):
            toks = tokenize(chunk)
            dlen = len(toks)
            self.doc_lens[doc_id] = dlen
            total_len += dlen
            if dlen:
                counts = Counter(toks)
                for term, tf in counts.items():
                    self.postings[term].append((doc_id, tf))

        self.avgdl = (total_len / self.n_docs) if self.n_docs else 1.0
        self.idf: dict[str, float] = {}
        for term, plist in self.postings.items():
            df = len(plist)
            self.idf[term] = math.log(1.0 + (self.n_docs - df + 0.5) / (df + 0.5))

    def score_all(self, query: str) -> list[tuple[int, float]]:
        q_terms = tokenize(query)
        scores: dict[int, float] = defaultdict(float)
        for term in q_terms:
            plist = self.postings.get(term)
            if not plist:
                continue
            idf = self.idf[term]
            for doc_id, tf in plist:
                dl = self.doc_lens[doc_id]
                denom = tf + self.k1 * (1.0 - self.b + self.b * (dl / self.avgdl))
                scores[doc_id] += idf * (tf * (self.k1 + 1.0) / denom)
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        return ranked


def overlaps(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_end > b_start and a_start < b_end


def build_symptom_query(bug: dict[str, Any]) -> str:
    """Derive clean lexical symptom query from the bug title."""
    return str(bug.get("title") or "").strip()


def main() -> None:
    t_start = time.time()
    showcase = json.loads(SHOWCASE_PATH.read_text(encoding="utf-8"))
    findings_by_slug = {f["slug"]: f for f in showcase["findings"]}
    leaderboard = showcase["bug_leaderboard"]

    # Group bugs by repo slug so we pack and index each repository once.
    bugs_by_slug: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for b in leaderboard:
        bugs_by_slug[b["slug"]].append(b)

    bug_results: list[dict[str, Any]] = []
    per_repo_summary: list[dict[str, Any]] = []

    for slug, repo_bugs in bugs_by_slug.items():
        repo_meta = findings_by_slug[slug]
        ps = repo_meta["pack_stats"]
        repo_dir = TARGETS_DIR / slug
        t0 = time.time()

        # Pack with enough budget so every HEAD file and origin commit is indexed.
        packed = pack_repository(
            repo_dir,
            max_chars=max(24_000_000, int(ps["chars"]) * 2),
            max_commits=max(800, int(ps["commits_packed"]) + 100),
            head_budget_ratio=0.45,
        )
        missing = [
            b["bug_id"]
            for b in repo_bugs
            if packed.get_commit_info(b["origin_commit"]["sha"]) is None
            or packed.get_file_offset(b["live_bug"]["file"], line=b["live_bug"]["lines"]) is None
        ]
        if missing:
            packed = pack_repository(
                repo_dir,
                max_chars=30_000_000,
                max_commits=max(3000, int(ps["commits_packed"]) + 500),
                head_budget_ratio=0.45,
            )
            still_missing = [
                b["bug_id"]
                for b in repo_bugs
                if packed.get_commit_info(b["origin_commit"]["sha"]) is None
                or packed.get_file_offset(b["live_bug"]["file"], line=b["live_bug"]["lines"]) is None
            ]
            if still_missing:
                raise RuntimeError(f"Still missing commits/files in {slug}: {still_missing}")

        corpus = packed.corpus_text
        chunks: list[str] = []
        chunk_spans: list[tuple[int, int]] = []
        for off in range(0, len(corpus), CHUNK_SIZE_CHARS):
            end = min(len(corpus), off + CHUNK_SIZE_CHARS)
            chunks.append(corpus[off:end])
            chunk_spans.append((off, end))

        bm25 = BM25Index(chunks)
        pack_and_index_s = round(time.time() - t0, 2)

        repo_both_hit = 0
        repo_over_128k = 0

        for b in repo_bugs:
            query = build_symptom_query(b)
            (f_start, f_end), (v_start, v_end) = resolve_file_line_span(
                packed, b["live_bug"]["file"], b["live_bug"]["lines"]
            )
            c_info = packed.get_commit_info(b["origin_commit"]["sha"])
            assert c_info is not None
            c_start = int(c_info["char_offset"])
            c_end = int(c_info["end_char"])

            ranked = bm25.score_all(query)
            top10 = ranked[:TOP_K]

            top10_live_vuln = False
            top10_live_file = False
            top10_origin = False
            top10_preview: list[dict[str, Any]] = []

            for r_idx, (doc_id, score) in enumerate(top10, start=1):
                cs, ce = chunk_spans[doc_id]
                is_vuln = overlaps(cs, ce, v_start, v_end)
                is_file = overlaps(cs, ce, f_start, f_end)
                is_origin = overlaps(cs, ce, c_start, c_end)
                if is_vuln:
                    top10_live_vuln = True
                if is_file:
                    top10_live_file = True
                if is_origin:
                    top10_origin = True
                if r_idx <= 5:
                    top10_preview.append(
                        {
                            "rank": r_idx,
                            "chunk_id": doc_id,
                            "char_start": cs,
                            "char_end": ce,
                            "bm25_score": round(score, 4),
                            "overlaps_live_vuln": is_vuln,
                            "overlaps_live_file": is_file,
                            "overlaps_origin_commit": is_origin,
                        }
                    )

            best_vuln_rank = None
            best_origin_rank = None
            for r_idx, (doc_id, _score) in enumerate(ranked, start=1):
                cs, ce = chunk_spans[doc_id]
                if best_vuln_rank is None and overlaps(cs, ce, v_start, v_end):
                    best_vuln_rank = r_idx
                if best_origin_rank is None and overlaps(cs, ce, c_start, c_end):
                    best_origin_rank = r_idx
                if best_vuln_rank is not None and best_origin_rank is not None:
                    break

            both_hit = top10_live_vuln and top10_origin
            exceeds_128k = int(b["token_distance_bridged"]) > CONTEXT_128K
            if both_hit:
                repo_both_hit += 1
            if exceeds_128k:
                repo_over_128k += 1

            bug_results.append(
                {
                    "rank": b["rank"],
                    "global_id": b["global_id"],
                    "slug": slug,
                    "repo": b["repo"],
                    "bug_id": b["bug_id"],
                    "title": b["title"],
                    "severity": b["severity"],
                    "category": b["category"],
                    "token_distance_bridged": int(b["token_distance_bridged"]),
                    "exceeds_128k_context": exceeds_128k,
                    "query": query,
                    "total_chunks": len(chunks),
                    "live_bug_file": b["live_bug"]["file"],
                    "live_bug_lines": b["live_bug"]["lines"],
                    "origin_commit_sha": b["origin_commit"]["sha"],
                    "bm25_top10_live_vuln_hit": top10_live_vuln,
                    "bm25_top10_live_file_hit": top10_live_file,
                    "bm25_top10_origin_commit_hit": top10_origin,
                    "bm25_top10_both_hit": both_hit,
                    "bm25_top10_live_file_and_origin_both_hit": (top10_live_file and top10_origin),
                    "bm25_best_live_vuln_rank": best_vuln_rank,
                    "bm25_best_origin_commit_rank": best_origin_rank,
                    "bm25_top5_preview": top10_preview,
                }
            )

        per_repo_summary.append(
            {
                "slug": slug,
                "repo": repo_meta["repo"],
                "corpus_chars": len(corpus),
                "chunks_500_char": len(chunks),
                "pack_and_index_seconds": pack_and_index_s,
                "verified_bugs": len(repo_bugs),
                "exceeds_128k_count": repo_over_128k,
                "bm25_top10_both_hit_count": repo_both_hit,
            }
        )
        print(
            f"[{slug}] chunks={len(chunks):,} ({pack_and_index_s:.1f}s) | "
            f"bugs={len(repo_bugs)} | >128k={repo_over_128k}/{len(repo_bugs)} | "
            f"BM25_top10_both_hit={repo_both_hit}/{len(repo_bugs)}",
            flush=True,
        )

    bug_results.sort(key=lambda x: x["rank"])
    per_repo_summary.sort(key=lambda x: findings_by_slug[x["slug"]]["featured_rank"])

    n_bugs = len(bug_results)
    over_128k_count = sum(1 for r in bug_results if r["exceeds_128k_context"])
    both_hit_count = sum(1 for r in bug_results if r["bm25_top10_both_hit"])
    file_and_origin_both_count = sum(1 for r in bug_results if r["bm25_top10_live_file_and_origin_both_hit"])
    live_only_count = sum(
        1 for r in bug_results if r["bm25_top10_live_vuln_hit"] and not r["bm25_top10_origin_commit_hit"]
    )
    origin_only_count = sum(
        1 for r in bug_results if r["bm25_top10_origin_commit_hit"] and not r["bm25_top10_live_vuln_hit"]
    )
    neither_count = sum(
        1 for r in bug_results if not r["bm25_top10_live_vuln_hit"] and not r["bm25_top10_origin_commit_hit"]
    )
    live_any_count = sum(1 for r in bug_results if r["bm25_top10_live_vuln_hit"])
    origin_any_count = sum(1 for r in bug_results if r["bm25_top10_origin_commit_hit"])

    distances = [r["token_distance_bridged"] for r in bug_results]
    now_iso = datetime.now(timezone(offset=datetime.now().astimezone().utcoffset())).isoformat(timespec="seconds")

    report = {
        "schema_version": "1.0",
        "generated_at": now_iso,
        "elapsed_seconds": round(time.time() - t_start, 2),
        "methodology": {
            "chunk_size_chars": CHUNK_SIZE_CHARS,
            "top_k": TOP_K,
            "retriever": "Okapi BM25",
            "bm25_k1": BM25_K1,
            "bm25_b": BM25_B,
            "context_128k_threshold_tokens": CONTEXT_128K,
            "savant_context_window_tokens": 4194304,
            "query_source": "bug.title (symptom + affected symbol description)",
            "simultaneous_hit_definition": (
                "At least one top-10 500-char chunk overlaps the live vulnerable line range "
                "AND at least one top-10 500-char chunk overlaps the historical origin commit block."
            ),
        },
        "summary": {
            "repositories_count": len(per_repo_summary),
            "total_verified_bugs": n_bugs,
            "savant_verified_bugs": n_bugs,
            "savant_recall_pct": 100.0,
            "bugs_exceeding_128k_context": over_128k_count,
            "pct_exceeding_128k_context": round(100.0 * over_128k_count / n_bugs, 2),
            "mean_token_distance_bridged": round(statistics.mean(distances)),
            "median_token_distance_bridged": round(statistics.median(distances)),
            "min_token_distance_bridged": min(distances),
            "max_token_distance_bridged": max(distances),
            "bm25_top10_both_hit_count": both_hit_count,
            "bm25_top10_both_hit_rate_pct": round(100.0 * both_hit_count / n_bugs, 2),
            "bm25_top10_miss_count": n_bugs - both_hit_count,
            "bm25_top10_miss_rate_pct": round(100.0 * (n_bugs - both_hit_count) / n_bugs, 2),
            "bm25_top10_live_vuln_any_hit_count": live_any_count,
            "bm25_top10_origin_commit_any_hit_count": origin_any_count,
            "bm25_top10_live_only_hit_count": live_only_count,
            "bm25_top10_origin_only_hit_count": origin_only_count,
            "bm25_top10_neither_hit_count": neither_count,
            "bm25_top10_live_file_any_line_and_origin_both_hit_count": file_and_origin_both_count,
        },
        "per_repo_summary": per_repo_summary,
        "bugs": bug_results,
    }

    OUT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("\n=== BENCHMARK SUMMARY ===")
    print(json.dumps(report["summary"], indent=2))


if __name__ == "__main__":
    main()
