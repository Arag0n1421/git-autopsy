#!/usr/bin/env python3
"""Deterministic live-HEAD reproduction suite for pallets/flask (pallets__flask).

Imports and exercises the cloned Flask HEAD source tree directly (`src/flask`)
without mocks, proving 6 real cross-history functional, state-corruption, and
lifecycle bugs on HEAD (49943b5a94412bf95524002da1a3a9de05dc44bf).

Usage:
  python data/repros/repro_pallets__flask.py                 # Assert all 6 bugs reproduce on HEAD
  FLASK_SRC_DIR=/path/to/patched/src python ... --expect-fixed  # Assert all 6 bugs are fixed
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

DEFAULT_FLASK_SRC = str((Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) / "pallets__flask" if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else ((Path(__file__).resolve().parents[3] / "_savant_targets" / "pallets__flask") if (Path(__file__).resolve().parents[3] / "_savant_targets" / "pallets__flask").is_dir() else (Path(tempfile.gettempdir()) / "git_autopsy_targets" / "pallets__flask"))) / "src")
ACTIVE_FLASK_SRC = os.environ.get("FLASK_SRC_DIR", DEFAULT_FLASK_SRC)
sys.path.insert(0, ACTIVE_FLASK_SRC)

import flask  # noqa: E402
from flask import (  # noqa: E402
    Blueprint,
    Flask,
    copy_current_request_context,
    request,
    stream_with_context,
    url_for,
)
from flask.cli import load_dotenv  # noqa: E402
from flask.globals import _cv_app  # noqa: E402
from flask.json.tag import JSONTag, TaggedJSONSerializer  # noqa: E402
from werkzeug.routing import BuildError  # noqa: E402


def _cleanup_context_var() -> None:
    """Ensure _cv_app is completely clean between isolated bug checks."""
    for _ in range(8):
        ctx = _cv_app.get(None)
        if ctx is None:
            break
        if hasattr(ctx, "_cv_tokens") and ctx._cv_tokens:
            _cv_app.reset(ctx._cv_tokens.pop())
            ctx._push_count = 0
        elif getattr(ctx, "_cv_token", None) is not None:
            _cv_app.reset(ctx._cv_token)
            ctx._cv_token = None
            ctx._push_count = 0
        else:
            break


def repro_bug_1() -> tuple[bool, str]:
    """BUG-1: stream_with_context + AppContext single-token refcount leak & interleaved crash.

    Origin commit: c2705ffd9ce1dc8476cb29eaf5ff5d4c719852d9 (2025-09-12, "merge app and request context")
    Live files:    src/flask/ctx.py (AppContext.push/pop) & src/flask/helpers.py (stream_with_context)
    """
    _cleanup_context_var()
    app = Flask("repro_bug1_primary")
    other_app = Flask("repro_bug1_other")

    @app.get("/stream")
    def streamed():
        def generate():
            yield f"app={flask.current_app.name};path={request.path}"

        return app.response_class(stream_with_context(generate()))

    client = app.test_client()
    resp = client.get("/stream", buffered=False)

    leaked_ctx = _cv_app.get(None)
    leaked_after_wsgi = leaked_ctx is not None and leaked_ctx.has_request

    interleaved_error: str | None = None
    observed_chunks: list[bytes] = []
    try:
        with other_app.app_context():
            observed_chunks = list(resp.response)
    except RuntimeError as exc:
        interleaved_error = f"{type(exc).__name__}: {exc}"
    finally:
        try:
            resp.close()
        except RuntimeError as exc:
            if interleaved_error is None:
                interleaved_error = f"{type(exc).__name__}: {exc}"
        _cleanup_context_var()

    # Also check non-request AppContext guard in stream_with_context
    accepted_non_request_ctx = False
    with app.app_context():
        try:
            _ = list(stream_with_context(iter(["chunk"])))
            accepted_non_request_ctx = True
        except RuntimeError:
            accepted_non_request_ctx = False
    _cleanup_context_var()

    bug_present = leaked_after_wsgi or interleaved_error is not None or accepted_non_request_ctx
    if bug_present:
        msg = (
            f"[REPRODUCED] BUG-1: After unbuffered wsgi_app('/stream') returned, "
            f"_cv_app leaked active request context={leaked_after_wsgi}; "
            f"consuming stream inside other_app.app_context() raised {interleaved_error!r}; "
            f"stream_with_context accepted non-request app_context={accepted_non_request_ctx}."
        )
    else:
        msg = (
            f"[FIXED] BUG-1: No _cv_app leak after wsgi_app, interleaved stream yielded "
            f"{observed_chunks!r} cleanly, and non-request app_context rejected."
        )
    return bug_present, msg


def repro_bug_2() -> tuple[bool, str]:
    """BUG-2: copy_current_request_context fails to reject non-request AppContexts.

    Origin commit: c2705ffd9ce1dc8476cb29eaf5ff5d4c719852d9 (2025-09-12, "merge app and request context")
    Live file:     src/flask/ctx.py:192-206
    """
    _cleanup_context_var()
    app = Flask("repro_bug2")
    raised_at_decorate = False
    late_worker_error: str | None = None

    with app.app_context():
        try:

            @copy_current_request_context
            def worker() -> str:
                return request.path

        except RuntimeError:
            raised_at_decorate = True
        else:
            try:
                worker()
            except RuntimeError as exc:
                late_worker_error = f"{type(exc).__name__}: {exc}"

    _cleanup_context_var()
    bug_present = not raised_at_decorate
    if bug_present:
        msg = (
            f"[REPRODUCED] BUG-2: @copy_current_request_context inside non-request "
            f"app.app_context() failed to raise RuntimeError at decoration time "
            f"(deferred worker crash: {late_worker_error!r})."
        )
    else:
        msg = (
            "[FIXED] BUG-2: @copy_current_request_context immediately raised RuntimeError "
            "when called inside a non-request AppContext."
        )
    return bug_present, msg


def repro_bug_3() -> tuple[bool, str]:
    """BUG-3: Nested Blueprint.register drops parent url_defaults while inheriting url_prefix.

    Origin commit: d7b6c1f6703df405c69da45e7e0ba3d1aed512ce (2022-10-31, "Fix subdomain inheritance for nested blueprints.")
    Live file:     src/flask/sansio/blueprints.py:349-378
    """
    app = Flask("repro_bug3")
    parent = Blueprint("parent", __name__, url_prefix="/<lang>", url_defaults={"lang": "en"})
    child = Blueprint("child", __name__, url_prefix="/items")

    @parent.route("/")
    def parent_index() -> str:
        return "parent"

    @child.route("/")
    def child_index() -> str:
        return "child"

    parent.register_blueprint(child)
    app.register_blueprint(parent)

    child_rule = next(r for r in app.url_map.iter_rules() if r.endpoint == "parent.child.child_index")
    build_err: str | None = None
    built_url: str | None = None

    with app.test_request_context("/en/"):
        parent_url = url_for("parent.parent_index")
        try:
            built_url = url_for("parent.child.child_index")
        except BuildError as exc:
            build_err = f"{type(exc).__name__}: {exc}"

    bug_present = build_err is not None or child_rule.defaults != {"lang": "en"}
    if bug_present:
        msg = (
            f"[REPRODUCED] BUG-3: parent route built {parent_url!r}, but nested child rule "
            f"{child_rule.rule!r} received defaults={child_rule.defaults!r} and url_for('parent.child.child_index') "
            f"failed with {build_err!r}."
        )
    else:
        msg = (
            f"[FIXED] BUG-3: nested child rule {child_rule.rule!r} inherited defaults={child_rule.defaults!r} "
            f"and built {built_url!r}."
        )
    return bug_present, msg


def repro_bug_4() -> tuple[bool, str]:
    """BUG-4: Multi-registration of Blueprint with name= mutates shared Blueprint.cli.name in-place.

    Origin commit: 5fdce4c331ac530280cc941179d364a07f4a1088 (2023-10-01, "Don't set the cli attribute in the sansio scaffold")
    Live file:     src/flask/sansio/blueprints.py:337-348
    """
    app1 = Flask("repro_bug4_app1")
    app2 = Flask("repro_bug4_app2")
    bp = Blueprint("api", __name__)

    @bp.cli.command("ping")
    def ping_cmd() -> None:
        pass

    original_bp_cli_name = bp.cli.name
    app1.register_blueprint(bp, name="v1", url_prefix="/v1")
    name_after_v1 = app1.cli.commands["v1"].name
    app1.register_blueprint(bp, name="v2", url_prefix="/v2")
    name_of_v1_after_v2 = app1.cli.commands["v1"].name
    app2.register_blueprint(bp, name="tenant_b", url_prefix="/b")
    name_of_v1_after_app2 = app1.cli.commands["v1"].name

    bug_present = (
        bp.cli.name != original_bp_cli_name
        or name_of_v1_after_v2 == "v2"
        or name_of_v1_after_app2 == "tenant_b"
    )
    if bug_present:
        msg = (
            f"[REPRODUCED] BUG-4: Registering Blueprint 'api' as 'v1', 'v2', and 'tenant_b' "
            f"mutated shared bp.cli.name in-place ({original_bp_cli_name!r} -> {name_after_v1!r} -> "
            f"{name_of_v1_after_v2!r} -> {name_of_v1_after_app2!r}), corrupting app1.cli.commands['v1'].name!"
        )
    else:
        msg = (
            f"[FIXED] BUG-4: Shared bp.cli.name remained {bp.cli.name!r} across multi-name "
            f"and multi-app registrations (app1 keys={sorted(app1.cli.commands)})."
        )
    return bug_present, msg


def repro_bug_5() -> tuple[bool, str]:
    """BUG-5: TaggedJSONSerializer.register(..., force=True) leaves overwritten tag in self.order.

    Origin commit: 77237093da25438c88b0a74c374a397d4bf823eb (2021-04-24, "Add initial type hints")
    Live file:     src/flask/json/tag.py:256-295
    """
    serializer = TaggedJSONSerializer()

    class SetTagV1(JSONTag):
        __slots__ = ()
        key = " st"

        def check(self, value: object) -> bool:
            return isinstance(value, set)

        def to_json(self, value: set[str]) -> dict[str, object]:
            return {"version": 1, "elements": sorted(value)}

        def to_python(self, value: dict[str, object]) -> set[str]:
            return set(value["elements"])  # type: ignore[arg-type]

    class SetTagV2(JSONTag):
        __slots__ = ()
        key = " st"

        def check(self, value: object) -> bool:
            return isinstance(value, set)

        def to_json(self, value: set[str]) -> list[str]:
            return sorted(value)

        def to_python(self, value: list[str]) -> set[str]:
            return set(value)

    serializer.register(SetTagV1, index=0)
    order_len_before = len(serializer.order)
    serializer.register(SetTagV2, force=True)
    order_len_after = len(serializer.order)

    original = {"alpha", "beta"}
    payload = serializer.dumps(original)
    roundtripped = serializer.loads(payload)

    bug_present = roundtripped != original or order_len_after != order_len_before
    if bug_present:
        msg = (
            f"[REPRODUCED] BUG-5: TaggedJSONSerializer.register(SetTagV2, force=True) left "
            f"SetTagV1 in serializer.order (len {order_len_before} -> {order_len_after}); "
            f"dumps({sorted(original)}) produced {payload} and loads() silently corrupted data to {sorted(roundtripped)}!"
        )
    else:
        msg = (
            f"[FIXED] BUG-5: SetTagV2 cleanly replaced SetTagV1 in serializer.order "
            f"(len={order_len_after}), round-tripping {sorted(roundtripped)} losslessly."
        )
    return bug_present, msg


def repro_bug_6() -> tuple[bool, str]:
    """BUG-6: cli.load_dotenv clobbers .flaskenv values with bare KEY declarations and misreports return bool.

    Origin commit: 2c3160304278d323da8485057770926d1b582579 (2024-11-07, "update env file precedence")
    Live file:     src/flask/cli.py:745-764
    """
    env_key = "FLASK_AUTOPSY_DOTENV_TEST_KEY"
    preexisting_key = "FLASK_AUTOPSY_PREEXISTING_KEY"
    old_cwd = os.getcwd()
    saved_1 = os.environ.pop(env_key, None)
    saved_2 = os.environ.get(preexisting_key)

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / ".flaskenv").write_text(f"{env_key}=from_flaskenv\n", encoding="utf-8")
            # Bare key declaration without `=` in .env (dotenv_values -> {env_key: None})
            (tmp / ".env").write_text(f"{env_key}\n", encoding="utf-8")

            os.chdir(tmpdir)
            rv_clobber = load_dotenv()
            resulting_val = os.environ.get(env_key)

            # Second check: when every key in dotenv is already present in os.environ, 0 vars are loaded
            (tmp / "only_existing.env").write_text(f"{preexisting_key}=from_file\n", encoding="utf-8")
            os.environ[preexisting_key] = "already_in_env"
            rv_noop = load_dotenv(tmp / "only_existing.env", load_defaults=False)
    finally:
        os.chdir(old_cwd)
        os.environ.pop(env_key, None)
        if saved_1 is not None:
            os.environ[env_key] = saved_1
        if saved_2 is None:
            os.environ.pop(preexisting_key, None)
        else:
            os.environ[preexisting_key] = saved_2

    bug_present = resulting_val != "from_flaskenv" or rv_noop is not False
    if bug_present:
        msg = (
            f"[REPRODUCED] BUG-6: Bare key in .env clobbered .flaskenv's {env_key}='from_flaskenv' "
            f"to {resulting_val!r} (load_dotenv() returned {rv_clobber}), and load_dotenv() returned "
            f"{rv_noop} when 0 env vars were actually loaded (all pre-existing in os.environ)."
        )
    else:
        msg = (
            f"[FIXED] BUG-6: .flaskenv value {resulting_val!r} preserved across bare key in .env "
            f"(returned {rv_clobber}), and load_dotenv() returned {rv_noop} when 0 vars were loaded."
        )
    return bug_present, msg


def main() -> int:
    parser = argparse.ArgumentParser(description="Reproduce live HEAD bugs in pallets/flask")
    parser.add_argument(
        "--expect-fixed",
        action="store_true",
        help="Assert all 6 bugs are fixed (exit 0 only when 0 bugs reproduce).",
    )
    args = parser.parse_args()

    checks = [
        ("BUG-1", repro_bug_1),
        ("BUG-2", repro_bug_2),
        ("BUG-3", repro_bug_3),
        ("BUG-4", repro_bug_4),
        ("BUG-5", repro_bug_5),
        ("BUG-6", repro_bug_6),
    ]

    print(f"Testing Flask from: {Path(flask.__file__).resolve()}")
    reproduced_count = 0
    for bug_id, fn in checks:
        reproduced, summary = fn()
        print(summary)
        if reproduced:
            reproduced_count += 1

    print(f"Summary: {reproduced_count}/{len(checks)} bugs reproduced on target tree.")
    if args.expect_fixed:
        return 0 if reproduced_count == 0 else 1
    return 0 if reproduced_count == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
