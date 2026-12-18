"""Comprehensive unit tests for Git Autopsy (packer, engine invariants, hygiene, HTTP server, CLI demo)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import httpx

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import git_autopsy.engine as engine_mod  # noqa: E402
from git_autopsy.engine import (  # noqa: E402
    SAVANT_MODEL,
    SNAP_MODEL,
    _enrich_bug_offsets,
    _read_dotenv_key,
    _sanitize_text,
    ask_cached,
    build_prefix_messages,
    compute_cost_telemetry,
    resolve_api_key,
    run_autopsy,
    stream_savant,
    triage_snap,
)
from git_autopsy.packer import (  # noqa: E402
    CHARS_PER_TOKEN,
    _run_git,
    compute_token_distance,
    estimate_tokens,
    lookup_commit_tok_offset,
    lookup_file_tok_offset,
    pack_repository,
    parse_repo_identity,
)
from git_autopsy.server import create_server, load_all_findings  # noqa: E402
from scripts import cli_demo  # noqa: E402


def _git_commit_env(date_iso: str) -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        {
            "LC_ALL": "C",
            "LANG": "C",
            "TZ": "UTC",
            "GIT_AUTHOR_NAME": "Forensic Tester",
            "GIT_AUTHOR_EMAIL": "tester@example.invalid",
            "GIT_COMMITTER_NAME": "Forensic Tester",
            "GIT_COMMITTER_EMAIL": "tester@example.invalid",
            "GIT_AUTHOR_DATE": date_iso,
            "GIT_COMMITTER_DATE": date_iso,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )
    return env


def _init_fixture_repo(repo_dir: Path, remote_url: str = "https://github.com/acme/vault-core.git") -> dict[str, str]:
    """Build a deterministic multi-commit git repository with tiered files, noise files, and history."""
    repo_dir.mkdir(parents=True, exist_ok=True)

    def git(*args: str, date_iso: str = "2024-01-15T10:00:00Z") -> str:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(repo_dir),
            env=_git_commit_env(date_iso),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        return proc.stdout.decode("utf-8", errors="replace").strip()

    git("init", "-q")
    git("remote", "add", "origin", remote_url)

    (repo_dir / "src").mkdir()
    (repo_dir / "tests").mkdir()
    (repo_dir / "examples").mkdir()
    (repo_dir / "docs").mkdir()
    (repo_dir / "node_modules" / "leftpad").mkdir(parents=True)
    (repo_dir / "assets").mkdir()

    # Multi-line core source file (30 lines) to exercise exact line-level token offset math.
    core_lines = [f"def step_{idx:02d}(value: int) -> int: return value + {idx}" for idx in range(1, 31)]
    (repo_dir / "src" / "engine_core.py").write_text("\n".join(core_lines) + "\n", encoding="utf-8")
    (repo_dir / "src" / "auth_guard.py").write_text(
        "def validate_session(exp_unit_ms: int, now_ms: int) -> bool:\n"
        "    return now_ms < exp_unit_ms\n",
        encoding="utf-8",
    )
    (repo_dir / "tests" / "test_core.py").write_text(
        "def test_smoke() -> None:\n    assert True\n",
        encoding="utf-8",
    )
    (repo_dir / "examples" / "demo_run.py").write_text(
        "print('example runner')\n",
        encoding="utf-8",
    )
    (repo_dir / "docs" / "architecture.md").write_text(
        "# Architecture Overview\nDeterministic 4M context.\n",
        encoding="utf-8",
    )
    (repo_dir / "config.json").write_text('{"version": 1}\n', encoding="utf-8")

    # Noise / excluded artifacts that packer MUST skip.
    (repo_dir / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    (repo_dir / "node_modules" / "leftpad" / "index.js").write_text("module.exports = {};\n", encoding="utf-8")
    (repo_dir / "assets" / "banner.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
    (repo_dir / "src" / "bundle.min.js").write_text("function a(){return 1}\n", encoding="utf-8")
    (repo_dir / "src" / "raw_blob.dat").write_bytes(b"header\x00binary_payload\x00tail")
    (repo_dir / "huge_dump.json").write_text('{"blob": "' + ("x" * 70_000) + '"}\n', encoding="utf-8")

    git("add", ".")
    git("commit", "-q", "-m", "Initial vault-core commit with tiered layout", date_iso="2024-01-15T10:00:00Z")
    sha_c1 = git("rev-parse", "HEAD")

    # Commit 2: contract change introducing a zombie assumption for distant callers.
    (repo_dir / "src" / "auth_guard.py").write_text(
        "def validate_session(exp_unit_sec: int, now_sec: int) -> bool:\n"
        "    # Migrated from milliseconds to Unix seconds.\n"
        "    return now_sec < exp_unit_sec\n",
        encoding="utf-8",
    )
    git("add", "src/auth_guard.py")
    git("commit", "-q", "-m", "Switch auth_guard timestamps from ms to seconds", date_iso="2024-06-20T14:30:00Z")
    sha_c2 = git("rev-parse", "HEAD")

    # Commit 3: caller still passing milliseconds on HEAD.
    (repo_dir / "src" / "caller.py").write_text(
        "from .auth_guard import validate_session\n\n"
        "def check_request(token_exp_sec: int, now_sec: int) -> bool:\n"
        "    # BUG: still multiplies now_sec by 1000 assuming old ms contract!\n"
        "    return validate_session(token_exp_sec, now_sec * 1000)\n",
        encoding="utf-8",
    )
    git("add", "src/caller.py")
    git("commit", "-q", "-m", "Add request session check caller", date_iso="2025-02-05T08:45:00Z")
    sha_c3 = git("rev-parse", "HEAD")

    return {"c1": sha_c1, "c2": sha_c2, "c3": sha_c3}


class _FakeStreamResponse:
    """Mock httpx streaming response yielding SSE lines or HTTP status errors."""

    def __init__(self, status_code: int = 200, lines: list[str] | None = None, error_body: bytes = b"") -> None:
        self.status_code = status_code
        self._lines = lines or []
        self._error_body = error_body

    def __enter__(self) -> "_FakeStreamResponse":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False

    def read(self) -> bytes:
        return self._error_body

    def iter_lines(self):
        for line in self._lines:
            yield line


class _FakePostResponse:
    """Mock httpx synchronous POST response for /v1/systemone."""

    def __init__(self, status_code: int = 200, payload: dict[str, Any] | None = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload or {}
        self.text = text or json.dumps(self._payload)

    def json(self) -> dict[str, Any]:
        return self._payload


class TestPackerTokenOffsetsAndDeterminism(unittest.TestCase):
    """Verify packer filtering, priority ordering, exact character/token offsets, and bridged distances."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="git_autopsy_packer_test_")
        cls.repo_dir = Path(cls._tmp.name) / "acme__vault-core"
        cls.shas = _init_fixture_repo(cls.repo_dir)
        cls.packed = pack_repository(cls.repo_dir)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_estimate_tokens_math(self) -> None:
        self.assertEqual(CHARS_PER_TOKEN, 4)
        self.assertEqual(estimate_tokens(-25), 0)
        self.assertEqual(estimate_tokens(0), 0)
        self.assertEqual(estimate_tokens(3), 0)
        self.assertEqual(estimate_tokens(4), 1)
        self.assertEqual(estimate_tokens(19), 4)
        self.assertEqual(estimate_tokens("abcd" * 250), 250)
        self.assertEqual(estimate_tokens("abcd" * 250 + "xyz"), 250)

    def test_file_filtering_and_priority_ordering(self) -> None:
        packed_files = list(self.packed.file_offsets.keys())
        # Included files across priority tiers + small json.
        for expected in (
            "src/auth_guard.py",
            "src/caller.py",
            "src/engine_core.py",
            "config.json",
            "tests/test_core.py",
            "examples/demo_run.py",
            "docs/architecture.md",
        ):
            self.assertIn(expected, packed_files)

        # Excluded lockfiles, node_modules, binary extensions, minified bundles, NUL-byte files, >64KB data JSON.
        for forbidden in (
            "package-lock.json",
            "node_modules/leftpad/index.js",
            "assets/banner.png",
            "src/bundle.min.js",
            "src/raw_blob.dat",
            "huge_dump.json",
        ):
            self.assertNotIn(forbidden, packed_files)
            self.assertNotIn(f"[FILE {forbidden}", self.packed.corpus_text)

        # Verify tier order: src/* (tier 0) < tests/* (tier 1) < examples/* (tier 2) < docs/* (tier 3).
        idx_src = packed_files.index("src/engine_core.py")
        idx_test = packed_files.index("tests/test_core.py")
        idx_example = packed_files.index("examples/demo_run.py")
        idx_doc = packed_files.index("docs/architecture.md")
        self.assertLess(idx_src, idx_test)
        self.assertLess(idx_test, idx_example)
        self.assertLess(idx_example, idx_doc)

    def test_exact_file_header_and_line_token_offsets(self) -> None:
        corpus = self.packed.corpus_text
        self.assertEqual(self.packed.pack_stats["chars"], len(corpus))
        self.assertEqual(self.packed.pack_stats["prompt_tokens"], estimate_tokens(len(corpus)))

        for rel_path, meta in self.packed.file_offsets.items():
            start_c = meta["char_offset"]
            end_c = meta["end_char"]
            block = corpus[start_c:end_c]
            expected_header = f"[FILE {rel_path} | tok_offset={meta['tok_offset']}]\n"
            self.assertTrue(
                block.startswith(expected_header),
                f"Block for {rel_path} did not start with expected header",
            )
            self.assertEqual(meta["tok_offset"], estimate_tokens(start_c))
            self.assertEqual(meta["end_tok_offset"], estimate_tokens(end_c))

        # Verify exact line-level offset arithmetic on 30-line `src/engine_core.py`.
        core_meta = self.packed.file_offsets["src/engine_core.py"]
        self.assertEqual(core_meta["lines"], 30)
        base_off = self.packed.get_file_offset("src/engine_core.py")
        self.assertEqual(base_off, core_meta["tok_offset"])
        self.assertEqual(self.packed.get_file_offset("src/engine_core.py", line=1), base_off)
        self.assertEqual(self.packed.get_file_offset("src/engine_core.py", line="1-5"), base_off)

        for target_line in (2, 10, 17, 30):
            needle = f"  {target_line:2d} | def step_{target_line:02d}("
            exact_char_pos = corpus.index(needle, core_meta["char_offset"], core_meta["end_char"])
            expected_tok = estimate_tokens(exact_char_pos)
            self.assertEqual(
                self.packed.get_file_offset("src/engine_core.py", line=target_line),
                expected_tok,
            )
            self.assertEqual(
                lookup_file_tok_offset(self.packed, "src/engine_core.py", line=f"{target_line}-{target_line + 3}"),
                expected_tok,
            )

        # Suffix and `./` normalization fallbacks.
        self.assertEqual(
            self.packed.get_file_offset("./src/engine_core.py", line=17),
            self.packed.get_file_offset("engine_core.py", line=17),
        )
        self.assertIsNone(self.packed.get_file_offset("src/does_not_exist.py"))

    def test_exact_commit_offsets_and_token_distance_bridged(self) -> None:
        corpus = self.packed.corpus_text
        self.assertEqual(self.packed.pack_stats["commits_packed"], 3)

        for sha_key in ("c1", "c2", "c3"):
            full_sha = self.shas[sha_key]
            info = self.packed.get_commit_info(full_sha)
            self.assertIsNotNone(info)
            assert info is not None
            self.assertEqual(info["sha"], full_sha)
            block = corpus[info["char_offset"] : info["end_char"]]
            expected_header = f"[COMMIT {full_sha} | date={info['date']} | tok_offset={info['tok_offset']}]\n"
            self.assertTrue(block.startswith(expected_header))
            self.assertEqual(info["tok_offset"], estimate_tokens(info["char_offset"]))
            # Prefix lookup must match full 40-char lookup.
            self.assertEqual(lookup_commit_tok_offset(self.packed, full_sha[:8]), info["tok_offset"])

        self.assertIsNone(self.packed.get_commit_offset(""))
        self.assertIsNone(self.packed.get_commit_offset("deadbeef0000"))

        # Verify exact token distance bridged between HEAD caller line 5 and historical commit c2.
        c2_sha = self.shas["c2"]
        caller_line5_tok = lookup_file_tok_offset(self.packed, "src/caller.py", line="5-6")
        c2_tok = lookup_commit_tok_offset(self.packed, c2_sha)
        self.assertIsNotNone(caller_line5_tok)
        self.assertIsNotNone(c2_tok)
        assert caller_line5_tok is not None and c2_tok is not None
        self.assertGreater(c2_tok, caller_line5_tok)

        bridged = compute_token_distance(self.packed, "src/caller.py", c2_sha[:10], line="5-6")
        self.assertEqual(bridged, abs(c2_tok - caller_line5_tok))
        self.assertIsNone(compute_token_distance(self.packed, "missing.py", c2_sha))

        # Verify `_enrich_bug_offsets` backfills exact offsets, full 40-char SHA, metadata, and bridged distance.
        raw_bugs = [
            {
                "title": "Zombie ms vs sec contract mismatch",
                "origin_commit": {"sha": c2_sha[:9], "tok_offset": 0},
                "live_bug": {"file": "caller.py", "lines": "5-6", "tok_offset": 0},
            }
        ]
        enriched = _enrich_bug_offsets(raw_bugs, self.packed)
        self.assertEqual(len(enriched), 1)
        b0 = enriched[0]
        self.assertEqual(b0["id"], "BUG-1")
        self.assertEqual(b0["origin_commit"]["sha"], c2_sha)
        self.assertEqual(b0["origin_commit"]["date"], "2024-06-20")
        self.assertEqual(b0["origin_commit"]["tok_offset"], c2_tok)
        self.assertEqual(b0["live_bug"]["tok_offset"], caller_line5_tok)
        self.assertEqual(b0["token_distance_bridged"], abs(c2_tok - caller_line5_tok))

    def test_packed_repository_dict_compatibility_and_parse_identity(self) -> None:
        self.assertIn("prompt_cache_key", self.packed)
        self.assertNotIn("nonexistent_field", self.packed)
        self.assertEqual(self.packed["slug"], "acme__vault-core")
        self.assertEqual(self.packed.get("repo"), "acme/vault-core")
        self.assertIn("corpus_text", list(self.packed.keys()))
        with self.assertRaises(KeyError):
            _ = self.packed["nonexistent_field"]

        without_corpus = self.packed.to_dict(include_corpus=False)
        self.assertNotIn("corpus_text", without_corpus)
        with_corpus = self.packed.to_dict(include_corpus=True)
        self.assertEqual(with_corpus["corpus_text"], self.packed.corpus_text)

        self.assertEqual(
            parse_repo_identity("git@github.com:org/proj.git"),
            ("org__proj", "org/proj", "https://github.com/org/proj"),
        )
        self.assertEqual(
            parse_repo_identity("https://github.com/org/proj/"),
            ("org__proj", "org/proj", "https://github.com/org/proj"),
        )
        self.assertEqual(
            parse_repo_identity("org/proj"),
            ("org__proj", "org/proj", "https://github.com/org/proj"),
        )


class TestPromptCacheKeyInvariance(unittest.TestCase):
    """Verify byte-stable prompt_cache_key invariance and SubQ Savant 1.4 / Snap 1.3 wire invariants."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="git_autopsy_cache_inv_")
        self.base_path = Path(self._tmp.name)
        self.repo_a = self.base_path / "workspace_alpha" / "acme__vault-core"
        self.shas = _init_fixture_repo(self.repo_a)

    def tearDown(self) -> None:
        with engine_mod._SESSION_LOCK:
            engine_mod._WARM_PACKS_BY_KEY.clear()
            engine_mod._SLUG_TO_KEY.clear()
        self._tmp.cleanup()

    def test_byte_identical_cache_key_across_runs_and_clone_directories(self) -> None:
        pack_1 = pack_repository(self.repo_a)
        pack_2 = pack_repository(self.repo_a)

        self.assertEqual(pack_1.corpus_text.encode("utf-8"), pack_2.corpus_text.encode("utf-8"))
        self.assertEqual(pack_1.prompt_cache_key, pack_2.prompt_cache_key)
        self.assertRegex(
            pack_1.prompt_cache_key,
            r"^git-autopsy-v1-acme__vault-core-[0-9a-f]{12}-[0-9a-f]{24}$",
        )

        # Clone into an unrelated filesystem directory and set the same canonical origin URL.
        repo_b = self.base_path / "completely_different_mount" / "nested_dir" / "clone_copy"
        subprocess.run(
            ["git", "clone", "-q", str(self.repo_a), str(repo_b)],
            env=_git_commit_env("2025-03-01T00:00:00Z"),
            check=True,
        )
        subprocess.run(
            ["git", "remote", "set-url", "origin", "https://github.com/acme/vault-core.git"],
            cwd=str(repo_b),
            env=_git_commit_env("2025-03-01T00:00:00Z"),
            check=True,
        )

        pack_b = pack_repository(repo_b)
        self.assertNotEqual(pack_1.repo_dir, pack_b.repo_dir)
        self.assertEqual(pack_1.head_sha, pack_b.head_sha)
        self.assertEqual(pack_1.corpus_text, pack_b.corpus_text)
        self.assertEqual(pack_1.prompt_cache_key, pack_b.prompt_cache_key)

        # Prefix messages [system, user, assistant] must be 100% byte-identical across queries.
        prefix_a = build_prefix_messages(pack_1.corpus_text)
        prefix_b = build_prefix_messages(pack_b.corpus_text)
        self.assertEqual(len(prefix_a), 3)
        self.assertEqual([m["role"] for m in prefix_a], ["system", "user", "assistant"])
        self.assertEqual(
            json.dumps(prefix_a, ensure_ascii=False).encode("utf-8"),
            json.dumps(prefix_b, ensure_ascii=False).encode("utf-8"),
        )

        # Mutating HEAD with a new commit MUST produce a new prompt_cache_key.
        (self.repo_a / "src" / "extra.py").write_text("X = 42\n", encoding="utf-8")
        subprocess.run(
            ["git", "add", "src/extra.py"],
            cwd=str(self.repo_a),
            env=_git_commit_env("2025-04-01T00:00:00Z"),
            check=True,
        )
        subprocess.run(
            ["git", "commit", "-q", "-m", "Add extra constant"],
            cwd=str(self.repo_a),
            env=_git_commit_env("2025-04-01T00:00:00Z"),
            check=True,
        )
        pack_mutated = pack_repository(self.repo_a)
        self.assertNotEqual(pack_1.head_sha, pack_mutated.head_sha)
        self.assertNotEqual(pack_1.prompt_cache_key, pack_mutated.prompt_cache_key)

    def test_savant_and_snap_protocol_and_warm_prefix_pinning(self) -> None:
        packed = pack_repository(self.repo_a)

        # `reasoning_effort="none"` is forbidden by Savant 1.4 contract.
        with self.assertRaises(ValueError):
            stream_savant(
                build_prefix_messages(packed.corpus_text),
                reasoning_effort="none",
                api_key="test-token-value-12345",
            )

        captured_savant_calls: list[dict[str, Any]] = []
        captured_snap_calls: list[dict[str, Any]] = []

        bug_json = json.dumps(
            {
                "verified_bugs": [
                    {
                        "id": "BUG-1",
                        "title": "Millisecond timestamp passed to second-based validator",
                        "severity": "high",
                        "category": "zombie_assumption",
                        "why_rag_missed_it": "Caller and contract migration commit sit far apart.",
                        "origin_commit": {"sha": self.shas["c2"][:10], "excerpt": "-exp_unit_ms\n+exp_unit_sec"},
                        "live_bug": {"file": "src/caller.py", "lines": "4-5", "code_excerpt": "now_sec * 1000"},
                        "fix_patch": "--- a/src/caller.py\n+++ b/src/caller.py",
                    }
                ]
            }
        )

        def fake_client_factory(*args: Any, **kwargs: Any) -> Any:
            call_idx = len(captured_savant_calls)

            class _ClientCtx:
                def __enter__(self_inner) -> "_ClientCtx":
                    return self_inner

                def __exit__(self_inner, exc_type: Any, exc: Any, tb: Any) -> bool:
                    return False

                def post(self_inner, url: str, *, headers: dict[str, str], json: dict[str, Any]) -> _FakePostResponse:
                    captured_snap_calls.append({"url": url, "headers": dict(headers), "json": dict(json)})
                    answers = {k: {"noul": 0.875} for k in json["questions"]}
                    return _FakePostResponse(200, {"answers": answers})

                def stream(
                    self_inner,
                    method: str,
                    url: str,
                    *,
                    headers: dict[str, str],
                    json: dict[str, Any],
                ) -> _FakeStreamResponse:
                    captured_savant_calls.append(
                        {"method": method, "url": url, "headers": dict(headers), "json": dict(json)}
                    )
                    is_warm = call_idx > 0
                    content_payload = "Follow-up answer verified." if is_warm else f"```json\n{bug_json}\n```"
                    sse_lines = [
                        ": keep-alive",
                        'data: {"choices":[{"delta":{"reasoning_content":"Inspecting offsets..."}}]}',
                        f"data: {json_mod_dumps({'choices': [{'delta': {'content': content_payload}, 'finish_reason': 'stop'}]})}",
                        json_mod_usage_line(
                            prompt_tokens=2_000_000,
                            cached_tokens=1_999_200 if is_warm else 0,
                            completion_tokens=400,
                            reasoning_tokens=150,
                        ),
                        "data: [DONE]",
                    ]
                    return _FakeStreamResponse(200, sse_lines)

            return _ClientCtx()

        def json_mod_dumps(obj: dict[str, Any]) -> str:
            return json.dumps(obj)

        def json_mod_usage_line(
            prompt_tokens: int,
            cached_tokens: int,
            completion_tokens: int,
            reasoning_tokens: int,
        ) -> str:
            chunk = {
                "choices": [],
                "usage": {
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "prompt_tokens_details": {"cached_tokens": cached_tokens},
                    "completion_tokens_details": {"reasoning_tokens": reasoning_tokens},
                },
            }
            return f"data: {json.dumps(chunk)}"

        with mock.patch("git_autopsy.engine.httpx.Client", side_effect=fake_client_factory):
            autopsy_res = run_autopsy(
                packed,
                reasoning_effort="high",
                api_key="unit-test-ephemeral-key",
                base_url="https://api.subq.ai/v1",
            )
            followup_1 = ask_cached(
                "Which other callers import validate_session?",
                slug=packed.slug,
                reasoning_effort="low",
                api_key="unit-test-ephemeral-key",
                base_url="https://api.subq.ai/v1",
            )
            followup_2 = ask_cached(
                "Generate a minimal regression test.",
                prompt_cache_key=packed.prompt_cache_key,
                reasoning_effort="max",
                api_key="unit-test-ephemeral-key",
                base_url="https://api.subq.ai/v1",
            )

        # Verify Snap 1.3 `/v1/systemone` payload & probabilities.
        self.assertEqual(len(captured_snap_calls), 1)
        snap_req = captured_snap_calls[0]
        self.assertTrue(snap_req["url"].endswith("/v1/systemone"))
        self.assertEqual(snap_req["json"]["model"], SNAP_MODEL)
        for q_spec in snap_req["json"]["questions"].values():
            self.assertEqual(q_spec["type"], "noul")
        self.assertEqual(autopsy_res["snap_triage"]["zombie_assumption_risk"], 0.875)

        # Verify Savant 1.4 wire invariants across cold autopsy + 2 warm follow-ups.
        self.assertEqual(len(captured_savant_calls), 3)
        first_prefix = captured_savant_calls[0]["json"]["messages"][:3]

        for idx, call in enumerate(captured_savant_calls):
            payload = call["json"]
            headers = call["headers"]
            self.assertTrue(call["url"].endswith("/v1/chat/completions"))
            self.assertEqual(payload["model"], SAVANT_MODEL)
            self.assertNotIn("temperature", payload, "Savant 1.4 MUST omit temperature completely")
            self.assertEqual(payload["max_tokens"], 16384)
            self.assertTrue(payload["stream"])
            self.assertEqual(payload["stream_options"], {"include_usage": True})
            self.assertEqual(payload["prompt_cache_key"], packed.prompt_cache_key)
            self.assertEqual(headers["x-session-id"], packed.prompt_cache_key)
            self.assertEqual(len(payload["messages"]), 4)
            self.assertEqual(
                payload["messages"][:3],
                first_prefix,
                f"3-message prefix drifted on call {idx}",
            )
            self.assertEqual(payload["messages"][3]["role"], "user")

        # Verify cold vs warm telemetry & enriched bug offsets.
        self.assertEqual(len(autopsy_res["verified_bugs"]), 1)
        self.assertEqual(autopsy_res["verified_bugs"][0]["origin_commit"]["sha"], self.shas["c2"])
        self.assertGreater(autopsy_res["verified_bugs"][0]["token_distance_bridged"], 0)

        self.assertEqual(autopsy_res["telemetry_cold"]["cache_hit_pct"], 0.0)
        # Cold cost: 2.0M * $0.10/M + 400 * $0.50/M = $0.20 + $0.0002 = $0.2002
        self.assertAlmostEqual(autopsy_res["telemetry"]["subq_cost_usd"], 0.2002, places=6)
        self.assertAlmostEqual(autopsy_res["telemetry"]["dense_cost_usd"], 4.0, places=6)

        # Warm cost: 800 * $0.10/M + 1,999,200 * $0.01/M + 400 * $0.50/M = 0.00008 + 0.019992 + 0.0002 = 0.020272
        self.assertEqual(followup_1["telemetry"]["cache_hit_pct"], 99.96)
        self.assertAlmostEqual(followup_1["telemetry"]["subq_cost_usd"], 0.020272, places=6)
        self.assertEqual(followup_2["answer"], "Follow-up answer verified.")


class TestSecretAndPathHygiene(unittest.TestCase):
    """Verify SUBQ_API_KEY and local user home paths are never leaked in errors, logs, or source files."""

    def test_sanitize_text_redacts_api_key_and_home_directory(self) -> None:
        home_dir = str(Path.home())
        fake_secret = "subq_live_secret_token_9988776655"
        with mock.patch.dict(os.environ, {"SUBQ_API_KEY": fake_secret}, clear=False):
            raw_msg = f"Failed reading {home_dir}/.hermes/.env with Authorization: Bearer {fake_secret}"
            cleaned = _sanitize_text(raw_msg)
            self.assertNotIn(fake_secret, cleaned)
            self.assertNotIn(home_dir, cleaned)
            self.assertIn("~/.hermes/.env", cleaned)
            self.assertIn("[REDACTED]", cleaned)

    def test_dotenv_parsing_and_resolve_api_key_priority_and_safe_errors(self) -> None:
        with tempfile.TemporaryDirectory(prefix="git_autopsy_env_") as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "# Comment line\n"
                "OTHER_VAR=abc\n"
                'export SUBQ_API_KEY="dotenv_secret_key_abcdef12345"\n',
                encoding="utf-8",
            )
            self.assertEqual(_read_dotenv_key(env_file, "SUBQ_API_KEY"), "dotenv_secret_key_abcdef12345")

            env_file_inline = Path(tmp) / ".env.inline"
            env_file_inline.write_text("SUBQ_API_KEY=bare_token_val_999 # trailing comment\n", encoding="utf-8")
            self.assertEqual(_read_dotenv_key(env_file_inline, "SUBQ_API_KEY"), "bare_token_val_999")

            # Priority 1: explicit argument overrides environment.
            with mock.patch.dict(os.environ, {"SUBQ_API_KEY": "env_secret_key_11111111"}, clear=False):
                self.assertEqual(resolve_api_key("explicit_key_22222222"), "explicit_key_22222222")
                # Priority 2: environment variable.
                self.assertEqual(resolve_api_key(None), "env_secret_key_11111111")

            # Priority 3: ~/.hermes/.env fallback when env var is unset.
            fake_home = Path(tmp) / "fake_home"
            (fake_home / ".hermes").mkdir(parents=True)
            (fake_home / ".hermes" / ".env").write_text("SUBQ_API_KEY='file_fallback_key_33333'\n", encoding="utf-8")
            env_without_key = {k: v for k, v in os.environ.items() if k != "SUBQ_API_KEY"}
            with mock.patch.dict(os.environ, env_without_key, clear=True):
                with mock.patch("git_autopsy.engine.Path.home", return_value=fake_home):
                    self.assertEqual(resolve_api_key(), "file_fallback_key_33333")

                # Missing everywhere -> error message must NOT contain real Path.home().
                empty_home = Path(tmp) / "empty_home"
                empty_home.mkdir()
                real_home = str(Path.home())
                with mock.patch("git_autopsy.engine.Path.home", return_value=empty_home):
                    with self.assertRaises(RuntimeError) as ctx:
                        resolve_api_key()
                    self.assertNotIn(real_home, str(ctx.exception))
                    self.assertNotIn(str(empty_home), str(ctx.exception))

    def test_upstream_http_errors_and_git_errors_scrub_secrets_and_home_path(self) -> None:
        home_dir = str(Path.home())
        fake_secret = "subq_secret_echoed_by_proxy_77777777"

        class _FailingClient:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                pass

            def __enter__(self) -> "_FailingClient":
                return self

            def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
                return False

            def stream(self, *args: Any, **kwargs: Any) -> _FakeStreamResponse:
                err = f"Upstream rejected key {fake_secret} from {home_dir}/config".encode("utf-8")
                return _FakeStreamResponse(status_code=401, error_body=err)

            def post(self, *args: Any, **kwargs: Any) -> _FakePostResponse:
                err_txt = f"Invalid token {fake_secret} at {home_dir}/snap"
                return _FakePostResponse(status_code=403, text=err_txt)

        with mock.patch.dict(os.environ, {"SUBQ_API_KEY": fake_secret}, clear=False):
            with mock.patch("git_autopsy.engine.httpx.Client", _FailingClient):
                with self.assertRaises(RuntimeError) as savant_err:
                    stream_savant(
                        [{"role": "user", "content": "ping"}],
                        max_retries=0,
                    )
                self.assertNotIn(fake_secret, str(savant_err.exception))
                self.assertNotIn(home_dir, str(savant_err.exception))

                with self.assertRaises(RuntimeError) as snap_err:
                    triage_snap({"repo": "x"}, {"q1": "Yes/No?"}, max_retries=0)
                self.assertNotIn(fake_secret, str(snap_err.exception))
                self.assertNotIn(home_dir, str(snap_err.exception))

        # `_run_git` error path also scrubs Path.home() from git stderr.
        with tempfile.TemporaryDirectory(prefix="git_autopsy_giterr_") as tmp_git:
            tmp_repo = Path(tmp_git) / "repo"
            _init_fixture_repo(tmp_repo)
            missing_inside_home = Path.home() / "nonexistent_git_autopsy_dir_xyz_987"
            with self.assertRaises(RuntimeError) as git_err:
                _run_git(
                    ["log", "-n", "1", "--", str(missing_inside_home)],
                    cwd=tmp_repo,
                    check=True,
                    timeout=10.0,
                )
            self.assertNotIn(home_dir, str(git_err.exception))
            self.assertIn("~/nonexistent_git_autopsy_dir_xyz_987", str(git_err.exception))

    def test_source_tree_contains_no_hardcoded_home_paths_or_env_key(self) -> None:
        home_dir = str(Path.home())
        live_key = os.environ.get("SUBQ_API_KEY", "").strip()
        if not live_key:
            hermes_env = Path.home() / ".hermes" / ".env"
            live_key = _read_dotenv_key(hermes_env, "SUBQ_API_KEY") or ""

        py_files = [
            *sorted((PROJECT_ROOT / "git_autopsy").glob("*.py")),
            *sorted((PROJECT_ROOT / "scripts").glob("*.py")),
            *sorted((PROJECT_ROOT / "tests").glob("*.py")),
        ]
        self.assertGreaterEqual(len(py_files), 6)
        for src_file in py_files:
            content = src_file.read_text(encoding="utf-8")
            self.assertNotIn(
                home_dir,
                content,
                f"Hardcoded local user home path found in {src_file.name}",
            )
            if live_key and len(live_key) >= 8:
                self.assertNotIn(
                    live_key,
                    content,
                    f"Hardcoded SUBQ_API_KEY leaked in {src_file.name}",
                )


class TestHTTPServerEndpoints(unittest.TestCase):
    """Test threaded HTTP server endpoints (/api/findings, /api/health, /api/autopsy, /api/ask, static)."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="git_autopsy_server_test_")
        self.root = Path(self._tmp.name)
        self.static_dir = self.root / "static"
        self.data_dir = self.root / "data"
        self.assets_dir = self.root / "assets"
        self.findings_dir = self.data_dir / "findings"

        self.static_dir.mkdir(parents=True)
        self.findings_dir.mkdir(parents=True)
        self.assets_dir.mkdir(parents=True)

        (self.static_dir / "index.html").write_text("<html><body>Git Autopsy UI</body></html>", encoding="utf-8")
        (self.static_dir / "app.js").write_text("console.log('autopsy');", encoding="utf-8")
        (self.assets_dir / "diagram.txt").write_text("architecture-diagram", encoding="utf-8")

        # Populate two findings + a curated `verified_showcase.json` + one malformed file to test warning resilience.
        finding_alpha = {
            "slug": "alpha__router",
            "repo": "alpha/router",
            "repo_url": "https://github.com/alpha/router",
            "head_sha": "a" * 40,
            "pack_stats": {"prompt_tokens": 1_900_000, "head_files": 210, "commits_packed": 950, "chars": 7_600_000},
            "verified_bugs": [
                {"id": "BUG-1", "title": "Stale route cache key", "severity": "high", "token_distance_bridged": 1_420_000}
            ],
        }
        finding_beta = {
            "slug": "beta__storage",
            "repo": "beta/storage",
            "repo_url": "https://github.com/beta/storage",
            "head_sha": "b" * 40,
            "pack_stats": {"prompt_tokens": 2_750_000, "head_files": 340, "commits_packed": 1800, "chars": 11_000_000},
            "verified_bugs": [
                {"id": "BUG-1", "title": "WAL fsync skipped on rotation", "severity": "critical", "token_distance_bridged": 2_100_000},
                {"id": "BUG-2", "title": "Zombie lock lease timeout", "severity": "high", "token_distance_bridged": 1_650_000},
            ],
        }
        (self.findings_dir / "alpha__router.json").write_text(json.dumps(finding_alpha), encoding="utf-8")
        (self.findings_dir / "beta__storage.json").write_text(json.dumps(finding_beta), encoding="utf-8")
        (self.findings_dir / "corrupt_entry.json").write_text("{not-valid-json", encoding="utf-8")

        # Showcase prioritizes beta__storage ahead of alpha__router and adds showcase metadata.
        showcase = {
            "findings": [
                {"slug": "beta__storage", "featured_rank": 1},
            ]
        }
        (self.data_dir / "verified_showcase.json").write_text(json.dumps(showcase), encoding="utf-8")

        self.httpd = create_server(
            host="127.0.0.1",
            port=0,
            static_dir=self.static_dir,
            data_dir=self.data_dir,
            assets_dir=self.assets_dir,
        )
        host, port = self.httpd.server_address[:2]
        self.base_url = f"http://{host}:{port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=5.0)
        self._tmp.cleanup()

    def test_health_options_static_and_traversal_guard(self) -> None:
        with httpx.Client(base_url=self.base_url, timeout=10.0) as client:
            health = client.get("/api/health")
            self.assertEqual(health.status_code, 200)
            self.assertEqual(health.headers.get("Access-Control-Allow-Origin"), "*")
            self.assertEqual(health.json(), {"ok": True, "service": "git-autopsy", "static_ready": True})

            opt = client.options("/api/findings")
            self.assertEqual(opt.status_code, 204)
            self.assertIn("POST", opt.headers.get("Access-Control-Allow-Methods", ""))

            root_html = client.get("/")
            self.assertEqual(root_html.status_code, 200)
            self.assertIn("Git Autopsy UI", root_html.text)

            asset_resp = client.get("/assets/diagram.txt")
            self.assertEqual(asset_resp.status_code, 200)
            self.assertEqual(asset_resp.text, "architecture-diagram")

            # Directory traversal outside static_dir must be rejected with 404.
            traversal = client.get("/static/..%2Fdata%2Fverified_showcase.json")
            self.assertEqual(traversal.status_code, 404)

    def test_get_api_findings_collection_and_single_slug(self) -> None:
        # Direct `load_all_findings` check + HTTP endpoint check.
        direct = load_all_findings(self.data_dir)
        self.assertTrue(direct["ok"])
        self.assertEqual(direct["count"], 2)
        self.assertEqual(direct["total_verified_bugs"], 3)

        with httpx.Client(base_url=self.base_url, timeout=10.0) as client:
            resp = client.get("/api/findings")
            self.assertEqual(resp.status_code, 200)
            body = resp.json()
            self.assertTrue(body["ok"])
            self.assertEqual(body["count"], 2)
            self.assertEqual(body["total_verified_bugs"], 3)

            # Curated showcase item `beta__storage` appears first with `in_showcase: True`.
            slugs_order = [item["slug"] for item in body["findings"]]
            self.assertEqual(slugs_order, ["beta__storage", "alpha__router"])
            self.assertTrue(body["findings"][0]["in_showcase"])
            self.assertEqual(body["findings"][0]["featured_rank"], 1)
            self.assertEqual(len(body["findings"][0]["verified_bugs"]), 2)
            self.assertIn("warnings", body)
            self.assertTrue(any("corrupt_entry.json" in w for w in body["warnings"]))

            # Trailing slash `/api/findings/` returns identical collection response.
            resp_slash = client.get("/api/findings/")
            self.assertEqual(resp_slash.status_code, 200)
            self.assertEqual(resp_slash.json()["count"], 2)

            # Single finding detail endpoint `/api/findings/<slug>`.
            single = client.get("/api/findings/beta__storage")
            self.assertEqual(single.status_code, 200)
            single_json = single.json()
            self.assertTrue(single_json["ok"])
            self.assertEqual(single_json["finding"]["repo"], "beta/storage")

            missing = client.get("/api/findings/nonexistent__repo")
            self.assertEqual(missing.status_code, 404)
            self.assertFalse(missing.json()["ok"])

    def test_post_autopsy_and_ask_endpoints_json_sse_persistence_and_hygiene(self) -> None:
        stub_autopsy = {
            "slug": "gamma__engine",
            "repo": "gamma/engine",
            "repo_url": "https://github.com/gamma/engine",
            "head_sha": "c" * 40,
            "prompt_cache_key": "git-autopsy-v1-gamma__engine-cccccccccccc-1234567890abcdef12345678",
            "pack_stats": {"prompt_tokens": 1_200_000, "head_files": 90, "commits_packed": 400, "chars": 4_800_000},
            "telemetry": {"prompt_tokens": 1_200_000, "cached_tokens": 0, "cache_hit_pct": 0.0, "ttft_ms": 22000.0, "total_ms": 30000.0, "subq_cost_usd": 0.1205},
            "telemetry_cold": {"prompt_tokens": 1_200_000, "cached_tokens": 0, "ttft_ms": 22000.0, "total_ms": 30000.0, "subq_cost_usd": 0.1205},
            "telemetry_warm": {},
            "snap_triage": {"zombie_assumption_risk": 0.91},
            "verified_bugs": [{"id": "BUG-1", "title": "Dropped epoch fence", "severity": "high", "token_distance_bridged": 980_000}],
            "raw_response": "{}",
            "reasoning": "checked commits",
        }

        def fake_run_autopsy(target: str, **kwargs: Any) -> dict[str, Any]:
            on_chunk = kwargs.get("on_chunk")
            if on_chunk is not None:
                on_chunk({"type": "stage", "stage": "packing", "target": target})
                on_chunk({"type": "delta", "content": "{}"})
            return dict(stub_autopsy)

        def fake_ask_cached(question: str, **kwargs: Any) -> dict[str, Any]:
            return {
                "slug": kwargs.get("slug") or "gamma__engine",
                "repo": "gamma/engine",
                "repo_url": "https://github.com/gamma/engine",
                "head_sha": "c" * 40,
                "prompt_cache_key": stub_autopsy["prompt_cache_key"],
                "pack_stats": stub_autopsy["pack_stats"],
                "question": question,
                "answer": "Epoch fence was removed in commit c2.",
                "reasoning": "warm cache hit",
                "telemetry": {"prompt_tokens": 1_200_000, "cached_tokens": 1_199_500, "cache_hit_pct": 99.96, "ttft_ms": 18200.0, "total_ms": 21000.0, "subq_cost_usd": 0.0122},
            }

        with httpx.Client(base_url=self.base_url, timeout=10.0) as client:
            # Validation errors (400).
            self.assertEqual(client.post("/api/autopsy", json={}).status_code, 400)
            self.assertEqual(
                client.post("/api/autopsy", json={"repo": "gamma/engine", "reasoning_effort": "none"}).status_code,
                400,
            )
            self.assertEqual(client.post("/api/ask", json={}).status_code, 400)
            self.assertEqual(client.post("/api/ask", json={"question": "Why?"}).status_code, 400)
            self.assertEqual(client.post("/api/unknown", json={}).status_code, 404)

            with mock.patch("git_autopsy.server.run_autopsy", side_effect=fake_run_autopsy), mock.patch(
                "git_autopsy.server.ask_cached", side_effect=fake_ask_cached
            ):
                # JSON POST /api/autopsy with `save=True` persists into findings/ and shows up on GET /api/findings/<slug>.
                res_json = client.post("/api/autopsy", json={"repo": "gamma/engine", "save": True})
                self.assertEqual(res_json.status_code, 200)
                self.assertTrue(res_json.json()["ok"])
                self.assertEqual(res_json.json()["slug"], "gamma__engine")

                saved_lookup = client.get("/api/findings/gamma__engine")
                self.assertEqual(saved_lookup.status_code, 200)
                self.assertEqual(saved_lookup.json()["finding"]["verified_bugs"][0]["title"], "Dropped epoch fence")

                # SSE POST /api/autopsy (`stream: True`).
                res_sse = client.post("/api/autopsy", json={"repo": "gamma/engine", "stream": True})
                self.assertEqual(res_sse.status_code, 200)
                self.assertIn("text/event-stream", res_sse.headers.get("Content-Type", ""))
                self.assertIn("event: stage", res_sse.text)
                self.assertIn("event: delta", res_sse.text)
                self.assertIn("event: done", res_sse.text)

                # JSON POST /api/ask.
                ask_resp = client.post(
                    "/api/ask",
                    json={"slug": "gamma__engine", "question": "Where was epoch fence removed?"},
                )
                self.assertEqual(ask_resp.status_code, 200)
                self.assertEqual(ask_resp.json()["telemetry"]["cache_hit_pct"], 99.96)

            # Error hygiene: if engine raises an exception containing Path.home() or SUBQ_API_KEY, HTTP 500 scrubs both.
            fake_secret = "subq_http_err_secret_55555555"
            home_dir = str(Path.home())
            with mock.patch.dict(os.environ, {"SUBQ_API_KEY": fake_secret}, clear=False):
                with mock.patch(
                    "git_autopsy.server.ask_cached",
                    side_effect=RuntimeError(f"boom {fake_secret} at {home_dir}/key"),
                ):
                    err_resp = client.post(
                        "/api/ask",
                        json={"slug": "gamma__engine", "question": "trigger failure"},
                    )
                    self.assertEqual(err_resp.status_code, 500)
                    raw_err_text = err_resp.text
                    self.assertNotIn(fake_secret, raw_err_text)
                    self.assertNotIn(home_dir, raw_err_text)
                    self.assertIn("[REDACTED]", raw_err_text)


class TestCliDemoScript(unittest.TestCase):
    """Verify scripts/cli_demo.py offline deterministic showcase and secret hygiene."""

    def test_cli_demo_offline_json_and_text_modes(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_demo.main(["--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["cache_key_invariant"])
        self.assertTrue(parsed["prefix_sha256_invariant"])
        self.assertGreater(parsed["offset_probe"]["token_distance_bridged"], 0)
        self.assertNotIn(str(Path.home()), buf.getvalue())

        buf_text = io.StringIO()
        with contextlib.redirect_stdout(buf_text):
            rc_text = cli_demo.main([])
        self.assertEqual(rc_text, 0)
        self.assertIn("Prompt Cache Key", buf_text.getvalue())
        self.assertNotIn(str(Path.home()), buf_text.getvalue())


if __name__ == "__main__":
    unittest.main()
