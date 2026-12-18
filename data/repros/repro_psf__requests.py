"""Standalone deterministic bug reproduction suite against live psf/requests HEAD."""

from __future__ import annotations

import io
import os
import sys
import tempfile
from email.message import Message
from pathlib import Path
from typing import Any

REPO_SRC = ((Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) / "psf__requests" if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else ((Path(__file__).resolve().parents[3] / "_savant_targets" / "psf__requests") if (Path(__file__).resolve().parents[3] / "_savant_targets" / "psf__requests").is_dir() else (Path(tempfile.gettempdir()) / "git_autopsy_targets" / "psf__requests"))) / "src")
sys.path.insert(0, str(REPO_SRC))

import requests  # noqa: E402
from requests.adapters import BaseAdapter, HTTPAdapter  # noqa: E402
from requests.auth import HTTPDigestAuth  # noqa: E402
from requests.exceptions import ChunkedEncodingError  # noqa: E402
from requests.structures import CaseInsensitiveDict  # noqa: E402
from requests.utils import get_auth_from_url, should_bypass_proxies  # noqa: E402
from urllib3.exceptions import ProtocolError  # noqa: E402


def _assert_head_import() -> None:
    loaded = Path(requests.__file__).resolve()
    assert loaded.is_relative_to(REPO_SRC.resolve()), (
        f"Expected requests from {REPO_SRC}, got {loaded}"
    )


class _DummyOrigResp:
    def __init__(self, headers_list: list[tuple[str, str]]) -> None:
        msg = Message()
        for k, v in headers_list:
            msg.add_header(k, v)
        self.msg = msg


class _DummyRaw:
    def __init__(
        self,
        body: bytes = b"",
        headers_list: list[tuple[str, str]] | None = None,
    ) -> None:
        self._buf = io.BytesIO(body)
        self.reason = "OK"
        self._original_response = _DummyOrigResp(headers_list or [])
        self.closed = False

    def stream(self, chunk_size: int = 1, decode_content: bool = True):
        while True:
            chunk = self._buf.read(chunk_size or 8192)
            if not chunk:
                break
            yield chunk

    def read(self, amt: int | None = None, decode_content: bool = True) -> bytes:
        return self._buf.read(amt)

    def close(self) -> None:
        self.closed = True

    def release_conn(self) -> None:
        pass


class _MockAdapter(BaseAdapter):
    def __init__(self, handler: Any) -> None:
        super().__init__()
        self.handler = handler
        self.calls: list[tuple[str, dict[str, str], bytes | str | None]] = []

    def send(self, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        body = request.body
        if hasattr(body, "read"):
            body = body.read()
        self.calls.append((str(request.url), dict(request.headers), body))
        return self.handler(self, request)

    def close(self) -> None:
        pass


def repro_bug_1_digest_auth_cross_origin_leak() -> str:
    """BUG-1: HTTPDigestAuth reuses cached last_nonce/chal across unrelated origins."""

    def handler(adapter: _MockAdapter, req: requests.PreparedRequest) -> requests.Response:
        r = requests.Response()
        r.request = req
        r.connection = adapter  # type: ignore[assignment]
        r.url = str(req.url)
        if req.url == "https://trusted.example/secret":
            if "Authorization" not in req.headers:
                r.status_code = 401
                r.headers = CaseInsensitiveDict(
                    {"WWW-Authenticate": 'Digest realm="corp", nonce="n1", qop="auth"'}
                )
                r.raw = _DummyRaw(b"unauth")
                return r
            r.status_code = 200
            r.headers = CaseInsensitiveDict()
            r.raw = _DummyRaw(b"trusted-ok")
            return r
        r.status_code = 200
        r.headers = CaseInsensitiveDict()
        r.raw = _DummyRaw(b"untrusted-ok")
        return r

    session = requests.Session()
    adapter = _MockAdapter(handler)
    session.mount("https://", adapter)
    session.auth = HTTPDigestAuth("alice", "s3cr3t")

    r1 = session.get("https://trusted.example/secret")
    assert r1.status_code == 200
    r2 = session.get("https://evil.example/webhook")
    assert r2.status_code == 200

    evil_url, evil_headers, _ = adapter.calls[-1]
    leaked_auth = evil_headers.get("Authorization")
    assert evil_url == "https://evil.example/webhook"
    assert (
        leaked_auth is not None
        and leaked_auth.startswith("Digest ")
        and 'username="alice"' in leaked_auth
        and 'realm="corp"' in leaked_auth
        and 'nonce="n1"' in leaked_auth
    )

    msg = (
        f"[BUG-1 REPRODUCED] After authenticating to https://trusted.example/secret, "
        f"subsequent request to {evil_url} preemptively leaked "
        f"Authorization='{leaked_auth[:72]}...'"
    )
    print(msg)
    return msg


def repro_bug_2_digest_401_drops_set_cookie() -> str:
    """BUG-2: HTTPDigestAuth.handle_401 drops 401 Set-Cookie when request already has Cookie."""

    def handler(adapter: _MockAdapter, req: requests.PreparedRequest) -> requests.Response:
        r = requests.Response()
        r.request = req
        r.connection = adapter  # type: ignore[assignment]
        r.url = str(req.url)
        if "Authorization" not in req.headers:
            r.status_code = 401
            headers_list = [
                ("WWW-Authenticate", 'Digest realm="corp", nonce="n1", qop="auth"'),
                ("Set-Cookie", "challenge_tok=xyz; Path=/"),
            ]
            r.headers = CaseInsensitiveDict(
                {
                    "WWW-Authenticate": 'Digest realm="corp", nonce="n1", qop="auth"',
                    "Set-Cookie": "challenge_tok=xyz; Path=/",
                }
            )
            r.raw = _DummyRaw(b"unauth", headers_list)
            return r
        r.status_code = 200
        r.headers = CaseInsensitiveDict()
        r.raw = _DummyRaw(b"ok")
        return r

    session = requests.Session()
    adapter = _MockAdapter(handler)
    session.mount("https://", adapter)
    session.cookies.set("session_id", "abc", domain="trusted.example", path="/")
    session.auth = HTTPDigestAuth("alice", "s3cr3t")

    resp = session.get("https://trusted.example/login")
    assert resp.status_code == 200
    assert len(adapter.calls) == 2

    retry_cookie = adapter.calls[1][1].get("Cookie", "")
    assert retry_cookie == "session_id=abc" and "challenge_tok=xyz" not in retry_cookie

    msg = (
        f"[BUG-2 REPRODUCED] 401 Digest response returned Set-Cookie 'challenge_tok=xyz', "
        f"but authenticated retry sent Cookie={retry_cookie!r} (new challenge cookie silently dropped)"
    )
    print(msg)
    return msg


def repro_bug_3_get_auth_from_url_drops_username_without_password() -> str:
    """BUG-3: get_auth_from_url discards username when password is omitted (no colon)."""
    no_colon = get_auth_from_url("http://alice@proxy.example:8080")
    with_colon = get_auth_from_url("http://alice:@proxy.example:8080")
    hdr_no_colon = HTTPAdapter().proxy_headers("http://alice@proxy.example:8080")
    hdr_with_colon = HTTPAdapter().proxy_headers("http://alice:@proxy.example:8080")

    assert no_colon == ("", "") and with_colon == ("alice", "")
    assert hdr_no_colon == {} and hdr_with_colon == {"Proxy-Authorization": "Basic YWxpY2U6"}

    msg = (
        f"[BUG-3 REPRODUCED] get_auth_from_url('http://alice@proxy.example:8080')={no_colon!r} "
        f"and HTTPAdapter.proxy_headers()={hdr_no_colon!r} (vs with colon {with_colon!r} -> {hdr_with_colon!r})"
    )
    print(msg)
    return msg


def repro_bug_4_merge_environment_settings_mutates_proxies() -> str:
    """BUG-4: Session.merge_environment_settings mutates caller-supplied proxies dict in-place."""
    session = requests.Session()
    caller_proxies = {"http": "http://my-proxy:8080"}
    old_https = os.environ.get("HTTPS_PROXY")
    os.environ["HTTPS_PROXY"] = "http://env-leaked-proxy:3128"
    try:
        merged = session.merge_environment_settings(
            "https://example.com/api", caller_proxies, None, None, None
        )
    finally:
        if old_https is None:
            os.environ.pop("HTTPS_PROXY", None)
        else:
            os.environ["HTTPS_PROXY"] = old_https

    assert merged["proxies"]["https"] == "http://env-leaked-proxy:3128"
    assert caller_proxies == {
        "http": "http://my-proxy:8080",
        "https": "http://env-leaked-proxy:3128",
    }

    msg = (
        f"[BUG-4 REPRODUCED] Session.merge_environment_settings mutated caller_proxies in-place "
        f"to {caller_proxies!r}"
    )
    print(msg)
    return msg


def repro_bug_5_should_bypass_proxies_ipv4_port_and_ipv6_brackets() -> str:
    """BUG-5: should_bypass_proxies ignores port in no_proxy for IPv4 and fails bracketed IPv6."""
    ipv4_port = should_bypass_proxies("http://127.0.0.1:8080/api", "127.0.0.1:8080")
    host_port = should_bypass_proxies("http://localhost:8080/api", "localhost:8080")
    ipv6_bracket = should_bypass_proxies("http://[::1]:8080/api", "[::1]:8080")

    assert ipv4_port is False and host_port is True and ipv6_bracket is False

    msg = (
        f"[BUG-5 REPRODUCED] should_bypass_proxies('http://127.0.0.1:8080/api', '127.0.0.1:8080')={ipv4_port!r} "
        f"(vs localhost:8080 -> {host_port!r}); bracketed IPv6 '[::1]:8080' -> {ipv6_bracket!r}"
    )
    print(msg)
    return msg


def repro_bug_6_prepared_request_copy_aliases_hooks() -> str:
    """BUG-6: PreparedRequest.copy() shares mutable hooks dict reference with original."""
    orig = requests.Request("GET", "https://example.com/resource").prepare()
    copied = orig.copy()
    assert copied.hooks is orig.hooks

    def extra_hook(resp: requests.Response, **kwargs: Any) -> requests.Response:
        return resp

    copied.register_hook("response", extra_hook)
    assert len(orig.hooks["response"]) == 1 and orig.hooks["response"][0] is extra_hook

    msg = (
        f"[BUG-6 REPRODUCED] PreparedRequest.copy() aliased hooks dict (copied.hooks is orig.hooks=True); "
        f"registering hook on copy mutated orig.hooks['response'] to len={len(orig.hooks['response'])}"
    )
    print(msg)
    return msg


def repro_bug_7_non_iterable_read_proxy_skips_body_position_on_307() -> str:
    """BUG-7: Non-iterable read()-only wrapper omits _body_position, sending 0 bytes on 307 redirect."""

    class ReadOnlyProxy:
        def __init__(self, payload: bytes) -> None:
            self._file = io.BytesIO(payload)

        def __getattr__(self, name: str) -> Any:
            if name == "__iter__":
                raise AttributeError(name)
            return getattr(self._file, name)

    def handler(adapter: _MockAdapter, req: requests.PreparedRequest) -> requests.Response:
        r = requests.Response()
        r.request = req
        r.connection = adapter  # type: ignore[assignment]
        r.url = str(req.url)
        if req.url == "https://example.com/start":
            r.status_code = 307
            r.headers = CaseInsensitiveDict({"Location": "/dest"})
            r.raw = _DummyRaw(b"")
            return r
        r.status_code = 200
        r.headers = CaseInsensitiveDict()
        r.raw = _DummyRaw(b"done")
        return r

    proxy_body = ReadOnlyProxy(b"streamed body")
    prep = requests.Request("POST", "https://example.com/start", data=proxy_body).prepare()
    assert prep.headers["Content-Length"] == "13"
    assert prep._body_position is None

    session = requests.Session()
    adapter = _MockAdapter(handler)
    session.mount("https://", adapter)
    session.post("https://example.com/start", data=ReadOnlyProxy(b"streamed body"))

    assert len(adapter.calls) == 2
    first_body = adapter.calls[0][2]
    redirect_body = adapter.calls[1][2]
    redirect_cl = adapter.calls[1][1]["Content-Length"]
    assert first_body == b"streamed body" and redirect_body == b"" and redirect_cl == "13"

    msg = (
        f"[BUG-7 REPRODUCED] ReadOnlyProxy POST prepared _body_position={prep._body_position!r}; "
        f"307 redirect sent {len(redirect_body)} bytes ({redirect_body!r}) with Content-Length={redirect_cl!r}"
    )
    print(msg)
    return msg


def repro_bug_8_response_content_forgets_error_on_second_access() -> str:
    """BUG-8: Response.content discards stream read exception and silently returns b'' on 2nd access."""

    class FailingRaw:
        def __init__(self) -> None:
            self._attempted = False

        def stream(self, chunk_size: int = 1, decode_content: bool = True):
            if not self._attempted:
                self._attempted = True
                yield b"partial"
                raise ProtocolError("Connection broken: IncompleteRead(5 bytes expected)")
            return

        def close(self) -> None:
            pass

        def release_conn(self) -> None:
            pass

    resp = requests.Response()
    resp.status_code = 200
    resp.raw = FailingRaw()

    first_exc: Exception | None = None
    try:
        _ = resp.content
    except ChunkedEncodingError as exc:
        first_exc = exc

    assert first_exc is not None
    second_content = resp.content
    assert second_content == b""

    msg = (
        f"[BUG-8 REPRODUCED] First r.content raised {type(first_exc).__name__}({first_exc}), "
        f"but second r.content silently succeeded returning {second_content!r}"
    )
    print(msg)
    return msg


def main() -> int:
    _assert_head_import()
    print(f"Testing live psf/requests HEAD from {requests.__file__}")
    results = [
        repro_bug_1_digest_auth_cross_origin_leak(),
        repro_bug_2_digest_401_drops_set_cookie(),
        repro_bug_3_get_auth_from_url_drops_username_without_password(),
        repro_bug_4_merge_environment_settings_mutates_proxies(),
        repro_bug_5_should_bypass_proxies_ipv4_port_and_ipv6_brackets(),
        repro_bug_6_prepared_request_copy_aliases_hooks(),
        repro_bug_7_non_iterable_read_proxy_skips_body_position_on_307(),
        repro_bug_8_response_content_forgets_error_on_second_access(),
    ]
    print(f"ALL {len(results)} LIVE HEAD BUGS DETERMINISTICALLY REPRODUCED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
