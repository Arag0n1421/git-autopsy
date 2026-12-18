"""Threaded HTTP server for Git Autopsy on 127.0.0.1:8810."""

from __future__ import annotations

import json
import mimetypes
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from .engine import (
    DEFAULT_MAX_CHARS,
    VALID_REASONING_EFFORTS,
    _sanitize_text,
    ask_cached,
    run_autopsy,
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8810

PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_DIR.parent
STATIC_DIR = PACKAGE_DIR / "static"
DATA_DIR = PROJECT_ROOT / "data"
ASSETS_DIR = PROJECT_ROOT / "assets"

_FAVICON_SVG = b"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none">
  <rect width="32" height="32" rx="6" fill="#0c0e12"/>
  <rect x="1" y="1" width="30" height="30" rx="5" stroke="#2a303c" stroke-width="1.5"/>
  <circle cx="10" cy="9" r="2.5" stroke="#e05a3a" stroke-width="2"/>
  <circle cx="10" cy="23" r="2.5" stroke="#2ea87e" stroke-width="2"/>
  <circle cx="22" cy="16" r="2.5" stroke="#ededf0" stroke-width="2"/>
  <path d="M10 11.5v9M12.2 10.2L19.8 14.8M12.2 21.8L19.8 17.2" stroke="#5f6675" stroke-width="1.75" stroke-linecap="round"/>
</svg>"""

_FALLBACK_INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Git Autopsy — SubQ Savant 1.4</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0b0d12; color: #e5e7eb; padding: 3rem; }
    code { background: #161b26; padding: 0.2rem 0.45rem; border-radius: 4px; color: #93c5fd; }
  </style>
</head>
<body>
  <h1>Git Autopsy Backend Online</h1>
  <p>Endpoints active: <code>GET /api/findings</code>, <code>POST /api/autopsy</code>, <code>POST /api/ask</code>.</p>
</body>
</html>
"""


def _extract_showcase_records(raw_showcase: Any) -> list[dict[str, Any]]:
    if isinstance(raw_showcase, list):
        return [item for item in raw_showcase if isinstance(item, dict)]
    if isinstance(raw_showcase, dict):
        for list_key in ("findings", "showcase", "repos", "items", "targets"):
            candidate = raw_showcase.get(list_key)
            if isinstance(candidate, list):
                return [item for item in candidate if isinstance(item, dict)]
        if "slug" in raw_showcase or "repo" in raw_showcase or "verified_bugs" in raw_showcase:
            return [raw_showcase]
    return []


def load_all_findings(data_dir: str | Path = DATA_DIR) -> dict[str, Any]:
    """Load and merge `data/findings/*.json` and `data/verified_showcase.json`."""
    root = Path(data_dir).resolve()
    findings_dir = root / "findings"
    showcase_path = root / "verified_showcase.json"

    by_slug: dict[str, dict[str, Any]] = {}
    ordered_slugs: list[str] = []
    warnings: list[str] = []

    if findings_dir.is_dir():
        for json_path in sorted(findings_dir.glob("*.json")):
            try:
                record = json.loads(json_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                warnings.append(f"{json_path.name}: {_sanitize_text(str(exc))}")
                continue
            if not isinstance(record, dict):
                continue
            slug = str(record.get("slug") or json_path.stem).strip()
            record.setdefault("slug", slug)
            by_slug[slug] = record
            if slug not in ordered_slugs:
                ordered_slugs.append(slug)

    raw_showcase: Any = None
    showcase_slugs: list[str] = []
    if showcase_path.is_file():
        try:
            raw_showcase = json.loads(showcase_path.read_text(encoding="utf-8"))
            for item in _extract_showcase_records(raw_showcase):
                slug = str(item.get("slug") or "").strip()
                if not slug and item.get("repo"):
                    slug = str(item["repo"]).strip().replace("/", "__")
                if not slug:
                    continue
                merged = dict(by_slug.get(slug) or {})
                merged.update(item)
                merged["slug"] = slug
                merged["in_showcase"] = True
                by_slug[slug] = merged
                if slug not in showcase_slugs:
                    showcase_slugs.append(slug)
                if slug not in ordered_slugs:
                    ordered_slugs.append(slug)
        except (OSError, json.JSONDecodeError) as exc:
            warnings.append(f"verified_showcase.json: {_sanitize_text(str(exc))}")

    # Showcase items appear first in curated order, followed by remaining findings.
    final_order = showcase_slugs + [s for s in ordered_slugs if s not in showcase_slugs]
    findings_list = [by_slug[s] for s in final_order if s in by_slug]
    total_bugs = sum(
        len(item.get("verified_bugs") or [])
        for item in findings_list
        if isinstance(item.get("verified_bugs"), list)
    )

    result: dict[str, Any] = {
        "ok": True,
        "count": len(findings_list),
        "total_verified_bugs": total_bugs,
        "findings": findings_list,
        "showcase": raw_showcase,
        "by_slug": by_slug,
    }
    if warnings:
        result["warnings"] = warnings
    return result


def _safe_resolve_child(base_dir: Path, rel_url_path: str) -> Path | None:
    clean_rel = rel_url_path.lstrip("/")
    if not clean_rel:
        return None
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / clean_rel).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError:
        return None
    return candidate if candidate.is_file() else None


class GitAutopsyHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        static_dir: Path = STATIC_DIR,
        data_dir: Path = DATA_DIR,
        assets_dir: Path = ASSETS_DIR,
    ) -> None:
        super().__init__(server_address, handler_class)
        self.static_dir = Path(static_dir).resolve()
        self.data_dir = Path(data_dir).resolve()
        self.assets_dir = Path(assets_dir).resolve()


class GitAutopsyRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: GitAutopsyHTTPServer  # type: ignore[assignment]

    def log_message(self, fmt: str, *args: Any) -> None:
        msg = fmt % args if args else fmt
        sys.stderr.write(f"[git-autopsy] {self.address_string()} - {_sanitize_text(msg)}\n")

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept")

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self._send_cors_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_bytes(
        self,
        status: int,
        data: bytes,
        content_type: str,
        *,
        cache_control: str = "no-cache",
    ) -> None:
        try:
            self.send_response(status)
            self._send_cors_headers()
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", cache_control)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_json_body(self, max_bytes: int = 2_000_000) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            raise ValueError("Missing Content-Length header on POST request")
        length = int(raw_len)
        if length <= 0:
            return {}
        if length > max_bytes:
            raise ValueError(f"Request payload exceeds {max_bytes} bytes")
        raw_bytes = self.rfile.read(length)
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Invalid JSON request body: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("JSON request body must be an object")
        return parsed

    def _wants_sse(self, body: dict[str, Any]) -> bool:
        if bool(body.get("stream")):
            return True
        accept = (self.headers.get("Accept") or "").lower()
        return "text/event-stream" in accept

    def _start_sse(self) -> None:
        self.send_response(HTTPStatus.OK)
        self._send_cors_headers()
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

    def _write_sse_event(self, event_name: str, data: dict[str, Any]) -> bool:
        encoded = f"event: {event_name}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n".encode("utf-8")
        try:
            self.wfile.write(encoded)
            self.wfile.flush()
            return True
        except (BrokenPipeError, ConnectionResetError):
            return False

    def do_OPTIONS(self) -> None:  # noqa: N802
        try:
            self.send_response(HTTPStatus.NO_CONTENT)
            self._send_cors_headers()
            self.send_header("Content-Length", "0")
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        route = unquote(parsed.path)

        if route == "/api/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "service": "git-autopsy",
                    "static_ready": (self.server.static_dir / "index.html").is_file(),
                },
            )
            return

        if route == "/favicon.ico":
            self._send_bytes(
                HTTPStatus.OK,
                _FAVICON_SVG,
                "image/svg+xml",
                cache_control="public, max-age=86400",
            )
            return

        if route in {"/api/showcase", "/api/showcase/"}:
            payload = load_all_findings(self.server.data_dir)
            raw_showcase = payload.get("showcase")
            if raw_showcase is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"ok": False, "error": "verified_showcase.json not found"},
                )
                return
            if isinstance(raw_showcase, dict):
                self._send_json(HTTPStatus.OK, {"ok": True, **raw_showcase})
            else:
                self._send_json(HTTPStatus.OK, {"ok": True, "showcase": raw_showcase})
            return

        if route.startswith("/api/repros/"):
            rel_name = route[len("/api/repros/") :].strip("/")
            repro_file = _safe_resolve_child(self.server.data_dir / "repros", rel_name)
            if repro_file is None or repro_file.suffix != ".py":
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"ok": False, "error": f"Repro script not found: {rel_name!r}"},
                )
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "filename": repro_file.name,
                    "path": f"data/repros/{repro_file.name}",
                    "code": repro_file.read_text(encoding="utf-8", errors="replace"),
                },
            )
            return

        if route == "/api/findings" or route == "/api/findings/":
            payload = load_all_findings(self.server.data_dir)
            self._send_json(HTTPStatus.OK, payload)
            return

        if route.startswith("/api/findings/"):
            slug = route[len("/api/findings/") :].strip("/")
            payload = load_all_findings(self.server.data_dir)
            item = payload["by_slug"].get(slug)
            if item is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"ok": False, "error": f"Finding not found for slug={slug!r}"},
                )
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "finding": item})
            return

        if route in {"/", "/index.html"}:
            index_file = self.server.static_dir / "index.html"
            if index_file.is_file():
                self._send_bytes(
                    HTTPStatus.OK,
                    index_file.read_bytes(),
                    "text/html; charset=utf-8",
                )
            else:
                self._send_bytes(
                    HTTPStatus.OK,
                    _FALLBACK_INDEX_HTML.encode("utf-8"),
                    "text/html; charset=utf-8",
                )
            return

        # Serve static assets under `/static/...`, `/assets/...`, or direct files in `git_autopsy/static/`.
        static_target: Path | None = None
        if route.startswith("/static/"):
            static_target = _safe_resolve_child(self.server.static_dir, route[len("/static/") :])
        elif route.startswith("/assets/"):
            static_target = _safe_resolve_child(self.server.assets_dir, route[len("/assets/") :])
        else:
            static_target = _safe_resolve_child(self.server.static_dir, route)

        if static_target is not None:
            mime_type, _ = mimetypes.guess_type(str(static_target))
            content_type = mime_type or "application/octet-stream"
            if content_type.startswith(("text/", "application/javascript", "application/json")):
                content_type = f"{content_type}; charset=utf-8"
            self._send_bytes(HTTPStatus.OK, static_target.read_bytes(), content_type)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Not found: {route}"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        route = unquote(parsed.path).rstrip("/")

        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": _sanitize_text(str(exc))})
            return

        if route == "/api/autopsy":
            self._handle_autopsy(body)
            return

        if route == "/api/ask":
            self._handle_ask(body)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown endpoint: {route}"})

    def _handle_autopsy(self, body: dict[str, Any]) -> None:
        target = (
            body.get("repo")
            or body.get("repo_url")
            or body.get("repo_url_or_path")
            or body.get("target")
            or ""
        )
        target_str = str(target).strip()
        if not target_str:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": "Missing required `repo` (URL, owner/repo, or local path)"},
            )
            return

        effort = str(body.get("reasoning_effort") or "high").strip().lower()
        if effort not in VALID_REASONING_EFFORTS:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "ok": False,
                    "error": f"Invalid reasoning_effort={effort!r}; choose low, high, or max",
                },
            )
            return

        try:
            max_chars = int(body.get("max_chars") or DEFAULT_MAX_CHARS)
        except (TypeError, ValueError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid `max_chars` integer"})
            return

        focus_query = str(body.get("focus_query") or body.get("focus") or body.get("query") or "").strip() or None
        run_snap = bool(body.get("run_snap", True))
        should_save = bool(body.get("save", False))

        if self._wants_sse(body):
            self._start_sse()

            def _on_chunk(evt: dict[str, Any]) -> None:
                self._write_sse_event(evt.get("type", "chunk"), evt)

            try:
                result = run_autopsy(
                    target_str,
                    max_chars=max_chars,
                    reasoning_effort=effort,
                    focus_query=focus_query,
                    run_snap=run_snap,
                    on_chunk=_on_chunk,
                )
                if should_save:
                    self._persist_finding(result)
                self._write_sse_event("done", {"ok": True, **result})
            except Exception as exc:
                self._write_sse_event("error", {"ok": False, "error": _sanitize_text(str(exc))})
            return

        try:
            result = run_autopsy(
                target_str,
                max_chars=max_chars,
                reasoning_effort=effort,
                focus_query=focus_query,
                run_snap=run_snap,
            )
            if should_save:
                self._persist_finding(result)
            self._send_json(HTTPStatus.OK, {"ok": True, **result})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": _sanitize_text(str(exc))})
        except Exception as exc:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"ok": False, "error": _sanitize_text(str(exc))},
            )

    def _handle_ask(self, body: dict[str, Any]) -> None:
        question = (
            body.get("question")
            or body.get("query")
            or body.get("prompt")
            or body.get("message")
            or ""
        )
        question_str = str(question).strip()
        if not question_str:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"ok": False, "error": "Missing required `question`"},
            )
            return

        slug = str(body.get("slug") or "").strip() or None
        prompt_cache_key = str(body.get("prompt_cache_key") or "").strip() or None
        repo_spec = (
            str(body.get("repo") or body.get("repo_url") or body.get("repo_url_or_path") or "").strip()
            or None
        )

        if not (slug or prompt_cache_key or repo_spec):
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "ok": False,
                    "error": "Provide at least one of `slug`, `repo`, or `prompt_cache_key`",
                },
            )
            return

        effort = str(body.get("reasoning_effort") or "low").strip().lower()
        if effort not in VALID_REASONING_EFFORTS:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "ok": False,
                    "error": f"Invalid reasoning_effort={effort!r}; choose low, high, or max",
                },
            )
            return

        try:
            max_chars = int(body.get("max_chars") or DEFAULT_MAX_CHARS)
        except (TypeError, ValueError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid `max_chars` integer"})
            return

        if self._wants_sse(body):
            self._start_sse()

            def _on_chunk(evt: dict[str, Any]) -> None:
                self._write_sse_event(evt.get("type", "chunk"), evt)

            try:
                result = ask_cached(
                    question_str,
                    repo_url_or_path=repo_spec,
                    slug=slug,
                    prompt_cache_key=prompt_cache_key,
                    max_chars=max_chars,
                    reasoning_effort=effort,
                    on_chunk=_on_chunk,
                )
                self._write_sse_event("done", {"ok": True, **result})
            except Exception as exc:
                self._write_sse_event("error", {"ok": False, "error": _sanitize_text(str(exc))})
            return

        try:
            result = ask_cached(
                question_str,
                repo_url_or_path=repo_spec,
                slug=slug,
                prompt_cache_key=prompt_cache_key,
                max_chars=max_chars,
                reasoning_effort=effort,
            )
            self._send_json(HTTPStatus.OK, {"ok": True, **result})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": _sanitize_text(str(exc))})
        except Exception as exc:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"ok": False, "error": _sanitize_text(str(exc))},
            )

    def _persist_finding(self, result: dict[str, Any]) -> Path:
        findings_dir = self.server.data_dir / "findings"
        findings_dir.mkdir(parents=True, exist_ok=True)
        slug = str(result.get("slug") or "repo").strip()
        out_path = findings_dir / f"{slug}.json"
        tmp_path = findings_dir / f".{slug}.json.tmp"
        serializable = {
            "slug": slug,
            "repo": result.get("repo", ""),
            "repo_url": result.get("repo_url", ""),
            "head_sha": result.get("head_sha", ""),
            "prompt_cache_key": result.get("prompt_cache_key", ""),
            "pack_stats": result.get("pack_stats", {}),
            "telemetry_cold": result.get("telemetry_cold", {}),
            "telemetry_warm": result.get("telemetry_warm", {}),
            "snap_triage": result.get("snap_triage", {}),
            "verified_bugs": result.get("verified_bugs", []),
        }
        tmp_path.write_text(json.dumps(serializable, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        tmp_path.replace(out_path)
        return out_path


def create_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    static_dir: Path = STATIC_DIR,
    data_dir: Path = DATA_DIR,
    assets_dir: Path = ASSETS_DIR,
) -> GitAutopsyHTTPServer:
    """Instantiate a configured `GitAutopsyHTTPServer` without blocking."""
    return GitAutopsyHTTPServer(
        (host, int(port)),
        GitAutopsyRequestHandler,
        static_dir=static_dir,
        data_dir=data_dir,
        assets_dir=assets_dir,
    )


def run_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    static_dir: Path = STATIC_DIR,
    data_dir: Path = DATA_DIR,
    assets_dir: Path = ASSETS_DIR,
) -> None:
    """Start the threaded Git Autopsy HTTP server on `127.0.0.1:8810`."""
    httpd = create_server(
        host=host,
        port=port,
        static_dir=static_dir,
        data_dir=data_dir,
        assets_dir=assets_dir,
    )
    bound_host, bound_port = httpd.server_address[:2]
    sys.stderr.write(f"[git-autopsy] Listening on http://{bound_host}:{bound_port}\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        sys.stderr.write("\n[git-autopsy] Shutting down server.\n")
    finally:
        httpd.server_close()
