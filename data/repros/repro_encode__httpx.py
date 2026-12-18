"""Standalone deterministic bug reproduction suite against live encode/httpx HEAD."""

from __future__ import annotations

import gzip
import io
import os
import sys
import tempfile
from pathlib import Path

REPO_ROOT = (Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) / "encode__httpx" if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else ((Path(__file__).resolve().parents[3] / "_savant_targets" / "encode__httpx") if (Path(__file__).resolve().parents[3] / "_savant_targets" / "encode__httpx").is_dir() else (Path(tempfile.gettempdir()) / "git_autopsy_targets" / "encode__httpx")))
sys.path.insert(0, str(REPO_ROOT))

import httpx  # noqa: E402


def _assert_head_import() -> None:
    loaded = Path(httpx.__file__).resolve()
    assert loaded.is_relative_to(REPO_ROOT.resolve()), (
        f"Expected httpx from {REPO_ROOT}, got {loaded}"
    )


def repro_bug_1_digest_auth_origin_leak_and_redirect_uri() -> str:
    """BUG-1: DigestAuth leaks cached _last_challenge across origins and signs pre-redirect URI."""
    observed_requests: list[tuple[str, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        auth_hdr = request.headers.get("Authorization")
        observed_requests.append((str(request.url), auth_hdr))
        if request.url.host == "trusted.example" and request.url.path == "/admin":
            return httpx.Response(301, headers={"Location": "/admin/"})
        if request.url.host == "trusted.example" and request.url.path == "/admin/":
            if not auth_hdr:
                return httpx.Response(
                    401,
                    headers={
                        "WWW-Authenticate": 'Digest realm="corp", nonce="n1", qop="auth"'
                    },
                )
            if 'uri="/admin/"' in auth_hdr:
                return httpx.Response(200, text="authenticated")
            return httpx.Response(400, text=f"rfc7616_uri_mismatch: {auth_hdr}")
        return httpx.Response(200, text="untrusted_ok")

    client = httpx.Client(
        transport=httpx.MockTransport(handler),
        auth=httpx.DigestAuth("alice", "s3cr3t"),
        follow_redirects=True,
    )
    resp_redirect = client.get("https://trusted.example/admin")
    resp_other = client.get("https://untrusted.example/webhook")
    assert resp_other.status_code == 200

    # 1) Redirected target /admin/ received Digest header signed for stale uri="/admin"
    assert resp_redirect.status_code == 400, f"Expected 400 mismatch, got {resp_redirect.status_code}"
    # 2) Subsequent request to untrusted.example preemptively leaked Digest Authorization header
    untrusted_url, leaked_auth = observed_requests[-1]
    assert untrusted_url == "https://untrusted.example/webhook"
    assert leaked_auth is not None and 'username="alice"' in leaked_auth and 'realm="corp"' in leaked_auth

    msg = (
        f"[BUG-1 REPRODUCED] Redirect 301->401 sent stale Digest uri='/admin' to '/admin/' "
        f"(status={resp_redirect.status_code}); subsequent cross-origin request to {untrusted_url} "
        f"preemptively leaked Authorization='{leaked_auth[:68]}...'"
    )
    print(msg)
    return msg


def repro_bug_2_partial_and_unflushed_filelike_content_length() -> str:
    """BUG-2: encode_content / peek_filelike_length Content-Length mismatch on partial or unflushed streams."""
    buf = io.BytesIO(b"HEADER_PAYLOAD")
    buf.read(7)  # advance cursor to offset 7; 7 bytes ("PAYLOAD") remain
    req_partial = httpx.Request("POST", "https://example.com/upload", content=buf)
    streamed_partial = b"".join(req_partial.stream)
    declared_partial = int(req_partial.headers["Content-Length"])

    assert declared_partial == 14 and len(streamed_partial) == 7, (
        f"Expected declared=14 vs actual=7, got {declared_partial} vs {len(streamed_partial)}"
    )

    with tempfile.TemporaryFile() as tmp:
        tmp.write(b"Hello, world!")  # 13 bytes buffered in Python user-space, not yet flushed to fd
        req_mp = httpx.Request(
            "POST",
            "https://example.com/upload",
            files={"file": tmp},
            headers={"Content-Type": "multipart/form-data; boundary=BOUNDARY"},
        )
        declared_mp = int(req_mp.headers["Content-Length"])
        actual_mp = len(req_mp.read())

    assert declared_mp == 129 and actual_mp == 142, (
        f"Expected declared=129 vs actual=142, got {declared_mp} vs {actual_mp}"
    )

    msg = (
        f"[BUG-2 REPRODUCED] Partial BytesIO at offset=7 declared Content-Length={declared_partial} "
        f"for {len(streamed_partial)} streamed bytes; unflushed TemporaryFile multipart declared "
        f"Content-Length={declared_mp} for {actual_mp} actual bytes"
    )
    print(msg)
    return msg


def repro_bug_3_headers_read_freezes_ascii_encoding() -> str:
    """BUG-3: Reading an ASCII Headers object mutates _encoding='ascii', crashing UTF-8 writes."""
    fresh = httpx.Headers({"X-Trace": "ascii-ok"})
    fresh["X-Author"] = "müller"
    assert fresh._encoding is None

    inspected = httpx.Headers({"X-Trace": "ascii-ok"})
    _ = inspected.get("X-Trace")  # triggers self.encoding -> caches self._encoding = "ascii"
    assert inspected._encoding == "ascii"

    raised_err: UnicodeEncodeError | None = None
    try:
        inspected["X-Author"] = "müller"
    except UnicodeEncodeError as exc:
        raised_err = exc

    assert raised_err is not None, "Expected UnicodeEncodeError after reading ASCII Headers"
    msg = (
        f"[BUG-3 REPRODUCED] Fresh Headers accepted UTF-8 value, but reading h.get('X-Trace') "
        f"mutated h._encoding={inspected._encoding!r} and raised {type(raised_err).__name__}: {raised_err}"
    )
    print(msg)
    return msg


def repro_bug_4_base_url_query_corrupted_by_raw_path_join() -> str:
    """BUG-4: BaseClient._enforce_trailing_slash and _merge_url append paths into base_url query string."""
    client = httpx.Client(base_url="https://api.example.com/v1?api_key=secret")
    req = client.build_request("GET", "/users")

    assert str(client.base_url) == "https://api.example.com/v1?api_key=secret/"
    assert str(req.url) == "https://api.example.com/v1?api_key=secret/users"
    assert req.url.path == "/v1"
    assert req.url.params["api_key"] == "secret/users"

    msg = (
        f"[BUG-4 REPRODUCED] Client(base_url='https://api.example.com/v1?api_key=secret')"
        f".build_request('GET', '/users') produced url='{req.url}' "
        f"(path={req.url.path!r}, api_key={req.url.params['api_key']!r})"
    )
    print(msg)
    return msg


def repro_bug_5_urlparse_uppercase_scheme_port_and_ipv6_netloc() -> str:
    """BUG-5: urlparse leaves default port unstripped on uppercase schemes and crashes on IPv6 netloc."""
    upper_url = httpx.URL("HTTP://example.com:80/test")
    lower_url = httpx.URL("http://example.com:80/test")

    assert upper_url.scheme == "http"
    assert upper_url.port == 80 and lower_url.port is None
    assert upper_url != lower_url

    ipv6_err: httpx.InvalidURL | None = None
    try:
        httpx.URL("http://example.com/test").copy_with(netloc=b"[::1]:8080")
    except httpx.InvalidURL as exc:
        ipv6_err = exc

    assert ipv6_err is not None, "Expected InvalidURL on copy_with(netloc=b'[::1]:8080')"
    msg = (
        f"[BUG-5 REPRODUCED] URL('HTTP://example.com:80/test').port={upper_url.port!r} "
        f"(!= lower {lower_url.port!r}, eq={upper_url == lower_url}); "
        f"copy_with(netloc=b'[::1]:8080') raised InvalidURL('{ipv6_err}')"
    )
    print(msg)
    return msg


def repro_bug_6_subdomain_idna_host_not_decoded() -> str:
    """BUG-6: URL.host fails to decode IDNA punycode when first domain label is ASCII."""
    apex = httpx.URL("http://müller.de/")
    sub = httpx.URL("http://www.müller.de/")

    assert apex.host == "müller.de"
    assert sub.host == "www.xn--mller-kva.de"

    msg = (
        f"[BUG-6 REPRODUCED] URL('http://müller.de/').host={apex.host!r} decoded to Unicode, "
        f"but URL('http://www.müller.de/').host={sub.host!r} remained raw punycode"
    )
    print(msg)
    return msg


def repro_bug_7_queryparams_hash_eq_violation() -> str:
    """BUG-7: QueryParams.__eq__ is order-independent while __hash__ is insertion-order dependent."""
    q1 = httpx.QueryParams("a=1&b=2")
    q2 = httpx.QueryParams("b=2&a=1")

    assert q1 == q2
    assert hash(q1) != hash(q2)
    assert len({q1, q2}) == 2

    msg = (
        f"[BUG-7 REPRODUCED] QueryParams('a=1&b=2') == QueryParams('b=2&a=1') is {q1 == q2}, "
        f"but hash(q1)!=hash(q2) and len({{q1, q2}})=={len({q1, q2})}"
    )
    print(msg)
    return msg


def repro_bug_8_gzip_multi_member_truncation() -> str:
    """BUG-8: GZipDecoder silently drops trailing members of RFC 1952 multi-member gzip responses."""
    concatenated_gzip = gzip.compress(b"hello ") + gzip.compress(b"world")
    assert gzip.decompress(concatenated_gzip) == b"hello world"

    resp = httpx.Response(
        200,
        headers={"Content-Encoding": "gzip"},
        content=concatenated_gzip,
    )
    assert resp.content == b"hello "

    msg = (
        f"[BUG-8 REPRODUCED] Multi-member gzip payload decoded to {resp.content!r} "
        f"({len(resp.content)} bytes) instead of {gzip.decompress(concatenated_gzip)!r} (11 bytes)"
    )
    print(msg)
    return msg


def main() -> int:
    _assert_head_import()
    print(f"Testing live encode/httpx HEAD from {httpx.__file__}")
    results = [
        repro_bug_1_digest_auth_origin_leak_and_redirect_uri(),
        repro_bug_2_partial_and_unflushed_filelike_content_length(),
        repro_bug_3_headers_read_freezes_ascii_encoding(),
        repro_bug_4_base_url_query_corrupted_by_raw_path_join(),
        repro_bug_5_urlparse_uppercase_scheme_port_and_ipv6_netloc(),
        repro_bug_6_subdomain_idna_host_not_decoded(),
        repro_bug_7_queryparams_hash_eq_violation(),
        repro_bug_8_gzip_multi_member_truncation(),
    ]
    print(f"ALL {len(results)} LIVE HEAD BUGS DETERMINISTICALLY REPRODUCED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
