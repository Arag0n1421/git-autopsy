"""Standalone deterministic bug reproduction suite against live tornadoweb/tornado HEAD."""

from __future__ import annotations

import asyncio
import datetime
import logging
import os
import socket
import ssl
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = (Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) / "tornadoweb__tornado" if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else ((Path(__file__).resolve().parents[3] / "_savant_targets" / "tornadoweb__tornado") if (Path(__file__).resolve().parents[3] / "_savant_targets" / "tornadoweb__tornado").is_dir() else (Path(tempfile.gettempdir()) / "git_autopsy_targets" / "tornadoweb__tornado")))
sys.path.insert(0, str(REPO_ROOT))

import tornado  # noqa: E402
from tornado import httpclient, httpserver, httputil, iostream, locale, netutil, web, websocket  # noqa: E402
from tornado.testing import bind_unused_port  # noqa: E402


def _assert_head_import() -> None:
    loaded = Path(tornado.__file__).resolve()
    assert loaded.is_relative_to(REPO_ROOT.resolve()), (
        f"Expected tornado from {REPO_ROOT}, got {loaded}"
    )


async def _repro_bug_1_async() -> str:
    captured_errors: list[tuple[int, BaseException]] = []

    class FlushBodylessHandler(web.RequestHandler):
        def get(self, status_str: str) -> None:
            status_code = int(status_str)
            self.set_status(status_code)
            try:
                self.flush()
            except Exception as exc:
                captured_errors.append((status_code, exc))
                raise

    app = web.Application(
        [(r"/empty/(204|304)", FlushBodylessHandler)],
        compress_response=True,
    )
    server = httpserver.HTTPServer(app)
    sock, port = bind_unused_port()
    server.add_sockets([sock])
    client = httpclient.AsyncHTTPClient(force_instance=True)
    try:
        client_excs: list[tuple[int, BaseException]] = []
        for code in (204, 304):
            try:
                await client.fetch(
                    f"http://127.0.0.1:{port}/empty/{code}",
                    headers={"Accept-Encoding": "gzip"},
                )
            except Exception as exc:
                client_excs.append((code, exc))

        assert len(captured_errors) == 2 and len(client_excs) == 2, (
            f"Expected 2 HTTPOutputError failures, got server={captured_errors!r}, client={client_excs!r}"
        )
        for code, server_exc in captured_errors:
            assert isinstance(server_exc, httputil.HTTPOutputError), (
                f"Expected HTTPOutputError on {code}, got {type(server_exc).__name__}: {server_exc}"
            )

        return (
            f"[BUG-1 REPRODUCED] Application(compress_response=True) 204+flush() and 304+flush() "
            f"both raised {type(captured_errors[0][1]).__name__}('{captured_errors[0][1]}') -> "
            f"client {type(client_excs[0][1]).__name__}/{type(client_excs[1][1]).__name__}"
        )
    finally:
        client.close()
        server.stop()


def repro_bug_1_gzip_flush_bodyless_response_crash() -> str:
    """BUG-1: GZipContentEncoding emits 10-byte gzip header on 204/304 flush() crashing HTTP1Connection."""
    msg = asyncio.run(_repro_bug_1_async())
    print(msg)
    return msg


async def _repro_bug_2_async() -> str:
    class NaiveMtimeStaticHandler(web.StaticFileHandler):
        def get_modified_time(self) -> datetime.datetime:
            return datetime.datetime(2026, 6, 1, 12, 0, 0)

    tmp_base = Path(tempfile.gettempdir())
    tmp_base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=str(tmp_base)) as td:
        sample = Path(td) / "hello.txt"
        sample.write_bytes(b"0123456789")
        app = web.Application(
            [(r"/files/(.*)", NaiveMtimeStaticHandler, {"path": td})],
            cross_origin_protection=False,
        )
        server = httpserver.HTTPServer(app)
        sock, port = bind_unused_port()
        server.add_sockets([sock])
        client = httpclient.AsyncHTTPClient(force_instance=True)
        try:
            base_resp = await client.fetch(f"http://127.0.0.1:{port}/files/hello.txt")
            last_modified = base_resp.headers["Last-Modified"]

            ims_resp = await client.fetch(
                f"http://127.0.0.1:{port}/files/hello.txt",
                headers={"If-Modified-Since": last_modified},
                raise_error=False,
            )
            assert ims_resp.code == 500, f"Expected 500 TypeError, got {ims_resp.code}"

            range_resp = await client.fetch(
                f"http://127.0.0.1:{port}/files/hello.txt",
                headers={"Range": "bytes=0-3", "If-Range": last_modified},
                raise_error=False,
            )
            assert range_resp.code == 200 and range_resp.body == b"0123456789", (
                f"Expected silent 200 full body due to naive/aware mismatch, got {range_resp.code}"
            )
            return (
                f"[BUG-2 REPRODUCED] Naive StaticFileHandler.get_modified_time() returned "
                f"HTTP {ims_resp.code} on If-Modified-Since={last_modified!r} and downgraded "
                f"Range+If-Range to HTTP {range_resp.code} (len={len(range_resp.body)}) instead of 206"
            )
        finally:
            client.close()
            server.stop()


def repro_bug_2_static_file_handler_naive_datetime() -> str:
    """BUG-2: StaticFileHandler.should_return_304 crashes (500) and _if_range_matches fails on naive mtime."""
    msg = asyncio.run(_repro_bug_2_async())
    print(msg)
    return msg


async def _repro_bug_3_async() -> str:
    class CompressedWSHandler(websocket.WebSocketHandler):
        def get_compression_options(self) -> dict[str, Any]:
            return {}

        def check_origin(self, origin: str) -> bool:
            return True

    app = web.Application([(r"/ws", CompressedWSHandler)])
    server = httpserver.HTTPServer(app)
    sock, port = bind_unused_port()
    server.add_sockets([sock])

    # 1) Server accepts and echoes valueless server_max_window_bits
    client_stream = iostream.IOStream(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
    try:
        await client_stream.connect(("127.0.0.1", port))
        req = (
            f"GET /ws HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Extensions: permessage-deflate; server_max_window_bits\r\n\r\n"
        ).encode("ascii")
        await client_stream.write(req)
        raw_resp = (await client_stream.read_until(b"\r\n\r\n")).decode("latin1")
        assert raw_resp.startswith("HTTP/1.1 101"), f"Unexpected status: {raw_resp!r}"
        ext_lines = [
            line for line in raw_resp.split("\r\n")
            if line.lower().startswith("sec-websocket-extensions:")
        ]
        assert ext_lines and "server_max_window_bits" in ext_lines[0], (
            f"Expected echoed valueless server_max_window_bits, got {ext_lines!r}"
        )
        server_echo = ext_lines[0]
    finally:
        client_stream.close()
        server.stop()

    # 2) Client accepts invalid valueless client_max_window_bits in server 101 response
    srv_sock, srv_port = bind_unused_port()

    async def handle_raw_server() -> None:
        conn, _ = await asyncio.get_running_loop().sock_accept(srv_sock)
        s = iostream.IOStream(conn)
        try:
            headers_raw = (await s.read_until(b"\r\n\r\n")).decode("latin1")
            key = ""
            for ln in headers_raw.split("\r\n"):
                if ln.lower().startswith("sec-websocket-key:"):
                    key = ln.split(":", 1)[1].strip()
            accept = websocket.WebSocketProtocol13.compute_accept_value(key)
            resp = (
                f"HTTP/1.1 101 Switching Protocols\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n"
                f"Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n"
            ).encode("ascii")
            await s.write(resp)
            await asyncio.sleep(0.05)
        finally:
            s.close()

    srv_sock.setblocking(False)
    srv_task = asyncio.create_task(handle_raw_server())
    try:
        ws = await websocket.websocket_connect(
            f"ws://127.0.0.1:{srv_port}/ws",
            compression_options={},
        )
        assert ws.protocol is not None and ws.protocol._compressor is not None
        assert (
            ws.headers.get("Sec-WebSocket-Extensions")
            == "permessage-deflate; client_max_window_bits"
        )
        ws.close()
    finally:
        await srv_task
        srv_sock.close()

    return (
        f"[BUG-3 REPRODUCED] Server accepted & echoed invalid {server_echo!r}; "
        f"WebSocketClientConnection accepted valueless server response "
        f"'Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits' instead of raising WebSocketError"
    )


def repro_bug_3_websocket_valueless_window_bits() -> str:
    """BUG-3: WebSocketProtocol13 accepts valueless server_max_window_bits / client_max_window_bits."""
    msg = asyncio.run(_repro_bug_3_async())
    print(msg)
    return msg


async def _repro_bug_4_async() -> str:
    class CloseOnOpenHandler(websocket.WebSocketHandler):
        def open(self) -> None:
            self.close(1000, "done")

    app = web.Application([(r"/ws", CloseOnOpenHandler)])
    server = httpserver.HTTPServer(app)
    sock, port = bind_unused_port()
    server.add_sockets([sock])
    ws = None
    try:
        ws = await websocket.websocket_connect(f"ws://127.0.0.1:{port}/ws")
        msg = await ws.read_message()
        assert msg is None and ws.close_code == 1000
        assert ws.protocol is not None and ws.protocol.is_closing()

        write_exc: BaseException | None = None
        try:
            ws.write_message("hello")
        except Exception as exc:
            write_exc = exc
        assert isinstance(write_exc, websocket.WebSocketClosedError)

        ping_exc: BaseException | None = None
        try:
            ws.ping(b"hi")
        except Exception as exc:
            ping_exc = exc
        assert isinstance(ping_exc, iostream.StreamClosedError) and not isinstance(
            ping_exc, websocket.WebSocketClosedError
        ), f"Expected StreamClosedError, got {type(ping_exc).__name__}"

        return (
            f"[BUG-4 REPRODUCED] After peer close (code={ws.close_code}), write_message() raised "
            f"{type(write_exc).__name__}, while ping() raised raw {type(ping_exc).__name__} "
            f"because ws.protocol remained set without is_closing() guard"
        )
    finally:
        if ws is not None:
            ws.close()
        server.stop()


def repro_bug_4_websocket_client_ping_closed_error() -> str:
    """BUG-4: WebSocketClientConnection.ping() raises StreamClosedError instead of WebSocketClosedError."""
    msg = asyncio.run(_repro_bug_4_async())
    print(msg)
    return msg


async def _repro_bug_5_async() -> str:
    sock_a, sock_b = socket.socketpair()
    orig_fd = sock_a.fileno()
    stream = iostream.IOStream(sock_a)
    wrap_exc: BaseException | None = None
    close_exc: BaseException | None = None
    fd_still_open = False
    try:
        try:
            await stream.start_tls(
                False,
                ssl_options={"certfile": str(Path(tempfile.gettempdir())) + "/definitely_missing_cert_12345.pem"},
            )
        except Exception as exc:
            wrap_exc = exc

        assert wrap_exc is not None
        assert stream.socket is None
        assert not stream.closed()
        try:
            os.fstat(orig_fd)
            fd_still_open = True
        except OSError:
            fd_still_open = False
        assert fd_still_open, "Expected orig_fd to remain leaked open"

        try:
            stream.close()
        except Exception as exc:
            close_exc = exc
        assert isinstance(close_exc, AttributeError), (
            f"Expected AttributeError in stream.close(), got {type(close_exc).__name__}: {close_exc}"
        )
        return (
            f"[BUG-5 REPRODUCED] start_tls() failed with {type(wrap_exc).__name__}; "
            f"fd={orig_fd} remained open (os.fstat succeeded={fd_still_open}), "
            f"stream.closed()={stream.closed()}, and stream.close() raised {type(close_exc).__name__}: {close_exc}"
        )
    finally:
        try:
            os.close(orig_fd)
        except OSError:
            pass
        sock_b.close()


def repro_bug_5_start_tls_leaks_fd_and_breaks_close() -> str:
    """BUG-5: IOStream.start_tls() drops handler & clears self.socket before ssl_wrap_socket(), leaking fd."""
    msg = asyncio.run(_repro_bug_5_async())
    print(msg)
    return msg


def repro_bug_6_locale_stale_cache_and_format_day_tz() -> str:
    """BUG-6: Locale loading leaves stale Locale._cache entries and format_day ignores tzinfo."""
    tmp_base = Path(tempfile.gettempdir())
    tmp_base.mkdir(parents=True, exist_ok=True)
    orig_translations = locale._translations
    orig_supported = locale._supported_locales
    orig_default = locale._default_locale
    orig_use_gettext = locale._use_gettext
    orig_cache = dict(locale.Locale._cache)
    try:
        locale.Locale._cache.clear()
        with tempfile.TemporaryDirectory(dir=str(tmp_base)) as d1, tempfile.TemporaryDirectory(
            dir=str(tmp_base)
        ) as d2:
            Path(d1, "es_ES.csv").write_text('"Hello","Hola v1"\n', encoding="utf-8")
            Path(d2, "es_ES.csv").write_text('"Hello","Hola v2"\n', encoding="utf-8")

            locale.load_translations(d1)
            first = locale.get("es_ES").translate("Hello")
            locale.load_translations(d2)
            second = locale.get("es_ES").translate("Hello")

            assert first == "Hola v1" and second == "Hola v1", (
                f"Expected stale cache 'Hola v1', got {first!r} -> {second!r}"
            )

        en = locale.get("en_US")
        # 2026-01-02 01:00+05:00 == 2026-01-01 20:00 UTC (Thursday, January 1)
        aware_plus5 = datetime.datetime(
            2026, 1, 2, 1, 0, tzinfo=datetime.timezone(datetime.timedelta(hours=5))
        )
        formatted_date = en.format_date(aware_plus5, gmt_offset=0, full_format=True)
        formatted_day = en.format_day(aware_plus5, gmt_offset=0)
        assert formatted_date.startswith("January 1, 2026"), formatted_date
        assert formatted_day == "Friday, January 2", formatted_day

        msg = (
            f"[BUG-6 REPRODUCED] Reloading translations returned stale {second!r} instead of 'Hola v2'; "
            f"en_US.format_date() -> {formatted_date!r} (Jan 1 UTC) while "
            f"en_US.format_day() -> {formatted_day!r} (wrong day)"
        )
        print(msg)
        return msg
    finally:
        locale._translations = orig_translations
        locale._supported_locales = orig_supported
        locale._default_locale = orig_default
        locale._use_gettext = orig_use_gettext
        locale.Locale._cache.clear()
        locale.Locale._cache.update(orig_cache)


def main() -> int:
    logging.getLogger("tornado").setLevel(logging.CRITICAL)
    _assert_head_import()
    print(f"Testing live tornadoweb/tornado HEAD from {tornado.__file__}")
    results = [
        repro_bug_1_gzip_flush_bodyless_response_crash(),
        repro_bug_2_static_file_handler_naive_datetime(),
        repro_bug_3_websocket_valueless_window_bits(),
        repro_bug_4_websocket_client_ping_closed_error(),
        repro_bug_5_start_tls_leaks_fd_and_breaks_close(),
        repro_bug_6_locale_stale_cache_and_format_day_tz(),
    ]
    print(f"ALL {len(results)} LIVE HEAD BUGS DETERMINISTICALLY REPRODUCED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
