"""Deterministic whole-repository + git-history packer for SubQ Savant 1.4."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

_SAVANT_TARGETS_DIR = Path(__file__).resolve().parent.parent.parent / "_savant_targets"
DEFAULT_CACHE_DIR = os.environ.get(
    "GIT_AUTOPSY_CACHE_DIR",
    str(_SAVANT_TARGETS_DIR)
    if _SAVANT_TARGETS_DIR.is_dir()
    else str(Path(tempfile.gettempdir()) / "git-autopsy-targets"),
)
DEFAULT_MAX_CHARS = 13_800_000
CHARS_PER_TOKEN = 4

# Allocation guardrails so huge HEAD trees never starve git commit archaeology.
DEFAULT_HEAD_BUDGET_RATIO = 0.62
DEFAULT_MAX_FILE_CHARS = 240_000
DEFAULT_MAX_COMMITS = 1800
DEFAULT_MAX_COMMIT_CHARS = 16_000

_COMMIT_DELIM = "===GIT_AUTOPSY_COMMIT==="

_SKIP_FILENAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
        "Cargo.lock",
        "poetry.lock",
        "uv.lock",
        "Pipfile.lock",
        "pdm.lock",
        "composer.lock",
        "Gemfile.lock",
        "go.sum",
        "flake.lock",
        "mix.lock",
        "pubspec.lock",
        "Podfile.lock",
        "Package.resolved",
    }
)

_SKIP_DIR_SEGMENTS = frozenset(
    {
        ".git",
        "node_modules",
        "vendor",
        "third_party",
        "3rdparty",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "out",
        "target",
        ".next",
        ".nuxt",
        "coverage",
        ".pytest_cache",
        ".mypy_cache",
        "site-packages",
    }
)

_SKIP_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".icns",
        ".svg",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".tgz",
        ".bz2",
        ".xz",
        ".zst",
        ".7z",
        ".rar",
        ".whl",
        ".jar",
        ".war",
        ".class",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".bin",
        ".o",
        ".a",
        ".lib",
        ".pyc",
        ".pyo",
        ".pyd",
        ".wasm",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".wav",
        ".ogg",
        ".flac",
        ".mov",
        ".avi",
        ".mkv",
        ".webm",
        ".parquet",
        ".feather",
        ".arrow",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".onnx",
        ".pt",
        ".pth",
        ".ckpt",
        ".safetensors",
        ".gguf",
        ".pkl",
        ".pickle",
        ".npy",
        ".npz",
        ".h5",
        ".hdf5",
        ".DS_Store",
    }
)

_SKIP_SUFFIXES = (
    ".min.js",
    ".min.mjs",
    ".min.css",
    ".bundle.js",
    ".chunk.js",
    ".js.map",
    ".css.map",
    ".d.ts.map",
    ".pb.go",
    "_pb2.py",
)

_DATA_EXTENSIONS = frozenset({".json", ".jsonl", ".ndjson", ".csv", ".tsv", ".xml"})
_MAX_DATA_FILE_BYTES = 64_000

# Git pathspec exclusions so `git log -p` on blobless clones skips giant lockfile/vendor diffs.
_GIT_LOG_EXCLUDES = [
    ":(exclude)package-lock.json",
    ":(exclude)*/package-lock.json",
    ":(exclude)yarn.lock",
    ":(exclude)*/yarn.lock",
    ":(exclude)pnpm-lock.yaml",
    ":(exclude)*/pnpm-lock.yaml",
    ":(exclude)Cargo.lock",
    ":(exclude)*/Cargo.lock",
    ":(exclude)poetry.lock",
    ":(exclude)*/poetry.lock",
    ":(exclude)uv.lock",
    ":(exclude)*/uv.lock",
    ":(exclude)Pipfile.lock",
    ":(exclude)composer.lock",
    ":(exclude)Gemfile.lock",
    ":(exclude)go.sum",
    ":(exclude)*/go.sum",
    ":(exclude)*.min.js",
    ":(exclude)*.min.css",
    ":(exclude)*.map",
    ":(exclude)*.svg",
    ":(exclude)*.snap",
    ":(exclude)vendor/**",
    ":(exclude)node_modules/**",
    ":(exclude)third_party/**",
    ":(exclude)dist/**",
    ":(exclude)build/**",
]


def estimate_tokens(chars_or_text: int | str) -> int:
    """Fast deterministic token offset estimate (1 token ~= 4 UTF-8 characters)."""
    char_count = chars_or_text if isinstance(chars_or_text, int) else len(chars_or_text)
    return max(0, char_count // CHARS_PER_TOKEN)


def _git_env() -> dict[str, str]:
    """Byte-stable environment for deterministic git subprocess output."""
    env = os.environ.copy()
    env.update(
        {
            "LC_ALL": "C",
            "LANG": "C",
            "TZ": "UTC",
            "GIT_PAGER": "cat",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )
    return env


def _run_git(
    args: list[str],
    *,
    cwd: Path | None = None,
    timeout: float = 600.0,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    cmd = [
        "git",
        "-c",
        "core.quotepath=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.renames=true",
        "-c",
        "color.ui=false",
        *args,
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=_git_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        stderr_txt = proc.stderr.decode("utf-8", errors="replace").strip()
        home_str = str(Path.home())
        if home_str:
            stderr_txt = stderr_txt.replace(home_str, "~")
        raise RuntimeError(f"git {' '.join(args[:3])} failed (rc={proc.returncode}): {stderr_txt}")
    return proc


def parse_repo_identity(
    repo_url_or_path: str | Path,
    repo_dir: Path | None = None,
) -> tuple[str, str, str]:
    """Resolve (slug, owner/repo, canonical_https_url) from a URL, owner/repo, or local path."""
    raw = str(repo_url_or_path).strip()

    # If a local directory was passed and we haven't extracted owner/repo yet, inspect git remote.
    candidate_path = Path(raw)
    if (repo_dir is not None or candidate_path.exists()) and "://" not in raw and not raw.startswith("git@"):
        target_dir = repo_dir or candidate_path
        if target_dir.is_dir():
            proc = _run_git(["remote", "get-url", "origin"], cwd=target_dir, check=False, timeout=15.0)
            remote_url = proc.stdout.decode("utf-8", errors="replace").strip()
            if remote_url:
                raw = remote_url
            else:
                name = target_dir.resolve().name
                if "__" in name:
                    owner, repo = name.split("__", 1)
                    return f"{owner}__{repo}", f"{owner}/{repo}", f"https://github.com/{owner}/{repo}"
                clean = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "local_repo"
                return f"local__{clean}", f"local/{clean}", f"https://github.com/local/{clean}"

    cleaned = raw.rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]

    # Match git@host:owner/repo or https://host/owner/repo
    ssh_match = re.match(r"^git@([^:]+):([^/]+)/([^/]+)$", cleaned)
    if ssh_match:
        host, owner, repo = ssh_match.groups()
        slug = f"{owner}__{repo}"
        return slug, f"{owner}/{repo}", f"https://{host}/{owner}/{repo}"

    url_match = re.match(r"^https?://([^/]+)/([^/]+)/([^/]+)$", cleaned)
    if url_match:
        host, owner, repo = url_match.groups()
        slug = f"{owner}__{repo}"
        return slug, f"{owner}/{repo}", f"https://{host}/{owner}/{repo}"

    shorthand_match = re.match(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$", cleaned)
    if shorthand_match:
        owner, repo = shorthand_match.groups()
        slug = f"{owner}__{repo}"
        return slug, f"{owner}/{repo}", f"https://github.com/{owner}/{repo}"

    fallback = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(cleaned).name).strip("_") or "repo"
    return f"local__{fallback}", f"local/{fallback}", cleaned


def _normalize_clone_url(repo_url_or_path: str) -> str:
    raw = repo_url_or_path.strip()
    if raw.startswith(("https://", "http://", "git@", "ssh://", "file://")):
        return raw
    if re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", raw):
        clean = raw[:-4] if raw.endswith(".git") else raw
        return f"https://github.com/{clean}.git"
    raise ValueError(f"Unsupported repository specifier: {repo_url_or_path!r}")


def clone_or_open(
    repo_url_or_path: str | Path,
    cache_dir: str | Path = DEFAULT_CACHE_DIR,
) -> Path:
    """Open an existing local git repository or clone it with `git clone --filter=blob:none`."""
    raw_str = str(repo_url_or_path).strip()
    if not raw_str:
        raise ValueError("repo_url_or_path must be non-empty")

    local_candidate = Path(raw_str).expanduser()
    if local_candidate.exists() and local_candidate.is_dir():
        top = _run_git(["rev-parse", "--show-toplevel"], cwd=local_candidate, timeout=15.0)
        return Path(top.stdout.decode("utf-8", errors="replace").strip()).resolve()

    cache_root = Path(cache_dir).expanduser().resolve()
    cache_root.mkdir(parents=True, exist_ok=True)

    slug, owner_repo, _ = parse_repo_identity(raw_str)
    repo_only = owner_repo.split("/")[-1]

    # Reuse existing clone in cache_dir under either `owner__repo` or `repo` naming convention.
    for candidate_name in (slug, repo_only):
        dest = cache_root / candidate_name
        if dest.is_dir() and (dest / ".git").exists():
            _run_git(["rev-parse", "HEAD"], cwd=dest, timeout=15.0)
            return dest.resolve()

    clone_url = _normalize_clone_url(raw_str)
    dest_dir = cache_root / slug
    _run_git(
        ["clone", "--filter=blob:none", clone_url, str(dest_dir)],
        timeout=900.0,
    )
    return dest_dir.resolve()


def _file_priority_key(rel_path: str) -> tuple[int, str]:
    """Deterministic ordering prioritizing production source files over tests/docs/examples."""
    lower = rel_path.lower()
    parts = lower.split("/")
    is_doc = lower.endswith((".md", ".rst", ".txt", ".adoc")) or any(
        p in {"docs", "doc", "site", "website"} for p in parts[:-1]
    )
    is_example = any(p in {"examples", "example", "benchmarks", "bench", "demos", "demo"} for p in parts[:-1])
    is_test = (
        any(p in {"test", "tests", "__tests__", "testing", "testdata", "fixtures"} for p in parts[:-1])
        or parts[-1].startswith("test_")
        or parts[-1].endswith(("_test.py", "_test.go", ".test.ts", ".test.js", ".spec.ts", ".spec.js"))
    )
    if is_doc:
        tier = 3
    elif is_example:
        tier = 2
    elif is_test:
        tier = 1
    else:
        tier = 0
    return (tier, rel_path)


def _should_skip_path(rel_path: str) -> bool:
    parts = rel_path.split("/")
    filename = parts[-1]
    if filename in _SKIP_FILENAMES:
        return True
    if any(seg in _SKIP_DIR_SEGMENTS for seg in parts[:-1]):
        return True
    lower = filename.lower()
    if any(lower.endswith(sfx) for sfx in _SKIP_SUFFIXES):
        return True
    ext = os.path.splitext(lower)[1]
    if ext in _SKIP_EXTENSIONS:
        return True
    return False


def _format_numbered_lines(text: str) -> tuple[str, int]:
    """Prefix every line with 1-based line numbers (`   1 | code`)."""
    lines = text.splitlines()
    if not lines:
        return "   1 | \n", 1
    width = max(4, len(str(len(lines))))
    formatted = "\n".join(f"{idx:>{width}} | {line}" for idx, line in enumerate(lines, start=1))
    return formatted + "\n", len(lines)


def _truncate_at_newline(text: str, limit: int, marker: str) -> str:
    if len(text) <= limit:
        return text
    cut = text.rfind("\n", 0, max(0, limit - len(marker) - 4))
    if cut <= 0:
        cut = max(0, limit - len(marker) - 4)
    return text[:cut].rstrip("\n") + "\n" + marker + "\n"


@dataclass
class PackedRepository:
    """Byte-stable packed corpus + token offset lookup index."""

    slug: str
    repo: str
    repo_url: str
    repo_dir: str
    head_sha: str
    prompt_cache_key: str
    corpus_text: str
    pack_stats: dict[str, int]
    file_offsets: dict[str, dict[str, Any]] = field(default_factory=dict)
    commit_offsets: dict[str, dict[str, Any]] = field(default_factory=dict)

    def get_file_offset(self, path: str, line: int | str | None = None) -> int | None:
        """Return token offset for a packed HEAD file (optionally refined to a 1-based line)."""
        norm = path.strip().lstrip("./")
        meta = self.file_offsets.get(norm)
        if meta is None:
            # Suffix fallback when caller omits leading subdirectory or passes leading slash.
            for candidate, info in self.file_offsets.items():
                if candidate == norm or candidate.endswith("/" + norm):
                    meta = info
                    break
        if meta is None:
            return None

        if line is None:
            return int(meta["tok_offset"])

        target_line = _parse_start_line(line)
        if target_line is None or target_line <= 1:
            return int(meta["tok_offset"])

        # Compute exact character offset of `target_line` inside the file block slice.
        block = self.corpus_text[meta["char_offset"] : meta["end_char"]]
        pos = 0
        # First line in block is `[FILE path | tok_offset=N]`, line 1 starts right after first `\n`.
        nl = block.find("\n")
        if nl == -1:
            return int(meta["tok_offset"])
        pos = nl + 1
        current_line = 1
        while current_line < target_line:
            nxt = block.find("\n", pos)
            if nxt == -1:
                break
            pos = nxt + 1
            current_line += 1
        return estimate_tokens(meta["char_offset"] + pos)

    def get_commit_offset(self, sha_or_prefix: str) -> int | None:
        """Return token offset for a packed commit SHA (full 40-char or unique prefix)."""
        info = self.get_commit_info(sha_or_prefix)
        return int(info["tok_offset"]) if info is not None else None

    def get_commit_info(self, sha_or_prefix: str) -> dict[str, Any] | None:
        """Return metadata dict (`sha`, `date`, `subject`, `tok_offset`) for a commit SHA/prefix."""
        needle = sha_or_prefix.strip().lower()
        if not needle:
            return None
        if needle in self.commit_offsets:
            return self.commit_offsets[needle]
        for full_sha, info in self.commit_offsets.items():
            if full_sha.startswith(needle):
                return info
        return None

    def token_distance(
        self,
        file_path: str,
        commit_sha: str,
        *,
        line: int | str | None = None,
    ) -> int | None:
        """Compute exact token distance bridged between a live HEAD file/line and an origin commit."""
        f_off = self.get_file_offset(file_path, line=line)
        c_off = self.get_commit_offset(commit_sha)
        if f_off is None or c_off is None:
            return None
        return abs(c_off - f_off)

    def to_dict(self, include_corpus: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {
            "slug": self.slug,
            "repo": self.repo,
            "repo_url": self.repo_url,
            "repo_dir": self.repo_dir,
            "head_sha": self.head_sha,
            "prompt_cache_key": self.prompt_cache_key,
            "pack_stats": dict(self.pack_stats),
            "file_offsets": self.file_offsets,
            "commit_offsets": self.commit_offsets,
        }
        if include_corpus:
            data["corpus_text"] = self.corpus_text
        return data

    # Dict-style access compatibility (`packed["corpus_text"]`, `packed.get(...)`, `"head_sha" in packed`)
    def __getitem__(self, key: str) -> Any:
        if hasattr(self, key):
            return getattr(self, key)
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default)

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and hasattr(self, key)

    def keys(self) -> Iterator[str]:
        return iter(
            (
                "slug",
                "repo",
                "repo_url",
                "repo_dir",
                "head_sha",
                "prompt_cache_key",
                "corpus_text",
                "pack_stats",
                "file_offsets",
                "commit_offsets",
            )
        )


def _parse_start_line(line: int | str) -> int | None:
    if isinstance(line, int):
        return line
    m = re.search(r"\d+", str(line))
    return int(m.group(0)) if m else None


def _iter_git_commits(repo_dir: Path, max_commits: int) -> list[tuple[str, str, str, str, str]]:
    """Run deterministic `git log --no-merges -n <max_commits> --date=short --stat -p`."""
    fmt = f"{_COMMIT_DELIM}%x00%H%x00%ad%x00%an%x00%s"
    args = [
        "log",
        "HEAD",
        "--no-merges",
        "-n",
        str(max_commits),
        "--date=short",
        f"--format={fmt}",
        "--stat",
        "-p",
        "--",
        ".",
        *_GIT_LOG_EXCLUDES,
    ]
    proc = _run_git(args, cwd=repo_dir, timeout=900.0, check=False)
    if proc.returncode != 0 and not proc.stdout:
        # Fallback without pathspec exclusions if an older git build rejects any exclude glob.
        fallback_args = [
            "log",
            "HEAD",
            "--no-merges",
            "-n",
            str(max_commits),
            "--date=short",
            f"--format={fmt}",
            "--stat",
            "-p",
        ]
        proc = _run_git(fallback_args, cwd=repo_dir, timeout=900.0, check=True)

    raw_log = proc.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")
    raw_entries = raw_log.split(_COMMIT_DELIM)
    commits: list[tuple[str, str, str, str, str]] = []
    for entry in raw_entries:
        if not entry.startswith("\x00"):
            continue
        first_nl = entry.find("\n")
        if first_nl == -1:
            header_part = entry[1:]
            body_part = ""
        else:
            header_part = entry[1:first_nl]
            body_part = entry[first_nl + 1 :]
        fields = header_part.split("\x00", 3)
        if len(fields) < 4:
            continue
        sha, date_str, author, subject = fields
        sha = sha.strip().lower()
        if len(sha) != 40:
            continue
        commits.append((sha, date_str.strip(), author.strip(), subject.strip(), body_part.strip("\n")))
    return commits


def pack_repository(
    repo_dir: str | Path,
    max_chars: int = DEFAULT_MAX_CHARS,
    *,
    max_commits: int = DEFAULT_MAX_COMMITS,
    max_file_chars: int = DEFAULT_MAX_FILE_CHARS,
    max_commit_chars: int = DEFAULT_MAX_COMMIT_CHARS,
    head_budget_ratio: float = DEFAULT_HEAD_BUDGET_RATIO,
) -> PackedRepository:
    """Pack HEAD source tree + up to 1,800 historical git commits into a byte-stable corpus."""
    root = Path(repo_dir).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Repository directory does not exist: {root}")

    head_proc = _run_git(["rev-parse", "HEAD"], cwd=root, timeout=15.0)
    head_sha = head_proc.stdout.decode("utf-8", errors="replace").strip().lower()
    slug, repo_name, repo_url = parse_repo_identity(root, repo_dir=root)

    ls_proc = _run_git(["ls-tree", "-r", "--name-only", "-z", "HEAD"], cwd=root, timeout=60.0)
    tracked_paths = [
        p.decode("utf-8", errors="replace")
        for p in ls_proc.stdout.split(b"\x00")
        if p
    ]
    candidate_paths = sorted(
        (p for p in tracked_paths if not _should_skip_path(p)),
        key=_file_priority_key,
    )

    chunks: list[str] = []
    current_chars = 0

    def _append(piece: str) -> None:
        nonlocal current_chars
        chunks.append(piece)
        current_chars += len(piece)

    preamble = (
        f"[REPOSITORY {repo_name} | head={head_sha} | url={repo_url}]\n"
        f"=== SECTION 1: HEAD SOURCE FILES ===\n\n"
    )
    _append(preamble)

    head_char_limit = int(max_chars * head_budget_ratio)
    file_offsets: dict[str, dict[str, Any]] = {}
    head_files_packed = 0

    for rel_path in candidate_paths:
        abs_path = root / rel_path
        try:
            if not abs_path.is_file() or abs_path.is_symlink():
                continue
            stat_size = abs_path.stat().st_size
            ext = os.path.splitext(rel_path.lower())[1]
            if ext in _DATA_EXTENSIONS and stat_size > _MAX_DATA_FILE_BYTES:
                continue
            if stat_size > max_file_chars * 4:
                raw_bytes = abs_path.read_bytes()[: max_file_chars * 2]
            else:
                raw_bytes = abs_path.read_bytes()
        except OSError:
            continue

        # Skip binary files containing NUL bytes in first 8 KiB.
        if b"\x00" in raw_bytes[:8192]:
            continue

        text = raw_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
        if len(text) > max_file_chars:
            text = _truncate_at_newline(
                text,
                max_file_chars,
                f"... [FILE TRUNCATED AT {max_file_chars} CHARS]",
            )

        numbered_body, line_count = _format_numbered_lines(text)
        start_char = current_chars
        tok_off = estimate_tokens(start_char)
        header = f"[FILE {rel_path} | tok_offset={tok_off}]\n"
        full_block = f"{header}{numbered_body}\n"

        if current_chars + len(full_block) > head_char_limit and head_files_packed > 0:
            # Keep scanning smaller core files if a single huge file exceeded remaining HEAD budget,
            # unless remaining HEAD budget is nearly exhausted (< 2,048 chars).
            if head_char_limit - current_chars < 2048:
                break
            continue

        if current_chars + len(full_block) > max_chars - 1024:
            break

        _append(full_block)
        end_char = current_chars
        file_offsets[rel_path] = {
            "tok_offset": tok_off,
            "end_tok_offset": estimate_tokens(end_char),
            "char_offset": start_char,
            "end_char": end_char,
            "lines": line_count,
        }
        head_files_packed += 1

    _append("=== SECTION 2: HISTORICAL GIT COMMIT LOG (NO-MERGES) ===\n\n")

    commits = _iter_git_commits(root, max_commits=max_commits)
    commit_offsets: dict[str, dict[str, Any]] = {}
    commits_packed = 0

    for sha, date_str, author, subject, body in commits:
        meta_header = f"Subject: {subject}\nAuthor: {author}\n"
        capped_body = _truncate_at_newline(
            body,
            max(1024, max_commit_chars - len(meta_header)),
            f"... [COMMIT DIFF TRUNCATED AT {max_commit_chars} CHARS]",
        )
        start_char = current_chars
        tok_off = estimate_tokens(start_char)
        commit_header = f"[COMMIT {sha} | date={date_str} | tok_offset={tok_off}]\n"
        commit_block = f"{commit_header}{meta_header}{capped_body}\n\n"

        if current_chars + len(commit_block) > max_chars:
            remaining = max_chars - current_chars
            if remaining < 1500:
                break
            # Fit a cleanly truncated final commit if enough budget remains.
            shrunk_body = _truncate_at_newline(
                capped_body,
                max(512, remaining - len(commit_header) - len(meta_header) - 64),
                "... [COMMIT DIFF TRUNCATED AT CORPUS BUDGET]",
            )
            commit_block = f"{commit_header}{meta_header}{shrunk_body}\n\n"
            if current_chars + len(commit_block) > max_chars:
                break

        _append(commit_block)
        end_char = current_chars
        commit_offsets[sha] = {
            "sha": sha,
            "date": date_str,
            "author": author,
            "subject": subject,
            "tok_offset": tok_off,
            "end_tok_offset": estimate_tokens(end_char),
            "char_offset": start_char,
            "end_char": end_char,
        }
        commits_packed += 1

    corpus_text = "".join(chunks)
    corpus_digest = hashlib.sha256(corpus_text.encode("utf-8")).hexdigest()[:24]
    safe_slug = re.sub(r"[^A-Za-z0-9._-]+", "-", slug)[:48]
    prompt_cache_key = f"git-autopsy-v1-{safe_slug}-{head_sha[:12]}-{corpus_digest}"

    pack_stats = {
        "prompt_tokens": estimate_tokens(len(corpus_text)),
        "head_files": head_files_packed,
        "commits_packed": commits_packed,
        "chars": len(corpus_text),
    }

    return PackedRepository(
        slug=slug,
        repo=repo_name,
        repo_url=repo_url,
        repo_dir=str(root),
        head_sha=head_sha,
        prompt_cache_key=prompt_cache_key,
        corpus_text=corpus_text,
        pack_stats=pack_stats,
        file_offsets=file_offsets,
        commit_offsets=commit_offsets,
    )


def lookup_file_tok_offset(
    packed: PackedRepository,
    file_path: str,
    line: int | str | None = None,
) -> int | None:
    """Module-level helper to look up a HEAD file (or file+line) token offset."""
    return packed.get_file_offset(file_path, line=line)


def lookup_commit_tok_offset(packed: PackedRepository, commit_sha: str) -> int | None:
    """Module-level helper to look up a commit SHA/prefix token offset."""
    return packed.get_commit_offset(commit_sha)


def compute_token_distance(
    packed: PackedRepository,
    file_path: str,
    commit_sha: str,
    *,
    line: int | str | None = None,
) -> int | None:
    """Module-level helper computing token distance bridged between HEAD code and a historical commit."""
    return packed.token_distance(file_path, commit_sha, line=line)
