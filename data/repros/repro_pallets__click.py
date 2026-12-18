"""Standalone deterministic bug reproduction suite against live pallets/click HEAD."""

from __future__ import annotations

import io
import math
import os
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = (Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) / "pallets__click" if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else ((Path(__file__).resolve().parents[3] / "_savant_targets" / "pallets__click") if (Path(__file__).resolve().parents[3] / "_savant_targets" / "pallets__click").is_dir() else (Path(tempfile.gettempdir()) / "git_autopsy_targets" / "pallets__click")))
SRC_ROOT = REPO_ROOT / "src"
sys.path.insert(0, str(SRC_ROOT))

import click  # noqa: E402
from click._compat import _FixupStream  # noqa: E402
from click.globals import get_current_context  # noqa: E402
from click.testing import CliRunner  # noqa: E402


def _assert_head_import() -> None:
    loaded = Path(click.__file__).resolve()
    assert loaded.is_relative_to(SRC_ROOT.resolve()), (
        f"Expected click from {SRC_ROOT}, got {loaded}"
    )


def repro_bug_1_atomic_file_overwrites_on_exception() -> str:
    """BUG-1: _AtomicFile.close ignores delete=True and replaces target file on exception."""
    with tempfile.TemporaryDirectory() as tmpdir:
        target = Path(tmpdir) / "config.json"
        target.write_text('{"good": true}', encoding="utf-8")

        raised = False
        try:
            with click.open_file(str(target), "w", atomic=True) as f:
                f.write('{"partial_corrupted": ')
                raise RuntimeError("simulated write failure")
        except RuntimeError:
            raised = True

        assert raised
        actual = target.read_text(encoding="utf-8")
        assert actual == '{"partial_corrupted": ', (
            f"Expected corrupted replacement, got {actual!r}"
        )
        leftover_tmps = [p.name for p in Path(tmpdir).iterdir() if p.name.startswith(".__atomic-write")]
        assert leftover_tmps == [], f"Unexpected temp files: {leftover_tmps}"

    msg = (
        "[BUG-1 REPRODUCED] click.open_file(..., 'w', atomic=True) ignored delete=True on "
        "RuntimeError in __exit__ and overwrote target file with partial content '{\"partial_corrupted\": '"
    )
    print(msg)
    return msg


def repro_bug_2_context_exit_leaks_current_context_on_teardown_error() -> str:
    """BUG-2: Context.__exit__ skips pop_context() when _close_with_exception_info raises."""
    assert get_current_context(silent=True) is None, "Expected empty context stack before test"

    ctx = click.Context(click.Command("leaky"))

    @ctx.call_on_close
    def _boom() -> None:
        raise RuntimeError("teardown failed")

    raised = False
    try:
        with ctx:
            assert get_current_context() is ctx
    except RuntimeError:
        raised = True

    assert raised
    leaked = get_current_context(silent=True)
    assert leaked is ctx, f"Expected leaked ctx {ctx!r}, got {leaked!r}"

    # Clean up thread-local stack so subsequent repros start clean.
    from click.globals import pop_context

    pop_context()
    assert get_current_context(silent=True) is None

    msg = (
        f"[BUG-2 REPRODUCED] Context.__exit__ raised RuntimeError in call_on_close and skipped "
        f"pop_context(), leaving closed {leaked!r} stuck on get_current_context()"
    )
    print(msg)
    return msg


def repro_bug_3_fixup_stream_writable_rejects_text_streams() -> str:
    """BUG-3: _FixupStream.writable probes write(b'') twice and never probes write('')."""

    class MinimalTextWriter:
        def __init__(self) -> None:
            self.chunks: list[str] = []

        def write(self, data: str) -> int:
            if not isinstance(data, str):
                raise TypeError(f"text stream expected str, got {type(data).__name__}")
            self.chunks.append(data)
            return len(data)

    raw_stream = MinimalTextWriter()
    fixed = _FixupStream(raw_stream)  # type: ignore[arg-type]

    # Direct str write succeeds, yet writable() falsely returns False.
    assert fixed.write("ok") == 2 and raw_stream.chunks == ["ok"]
    assert not hasattr(raw_stream, "writable")
    writable_result = fixed.writable()
    assert writable_result is False, f"Expected False bug, got {writable_result!r}"

    msg = (
        "[BUG-3 REPRODUCED] _FixupStream(MinimalTextWriter).writable() returned False after "
        "probing write(b'') twice with TypeError instead of write(''), even though write('ok') succeeded"
    )
    print(msg)
    return msg


def repro_bug_4_path_executable_checks_unresolved_value() -> str:
    """BUG-4: Path(resolve_path=True, executable=True) checks os.access(value) instead of rv."""
    with tempfile.TemporaryDirectory() as tmpdir:
        script = Path(tmpdir) / "run.sh"
        script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        os.chmod(script, 0o755)

        unnormalized = str(Path(tmpdir) / "nonexistent_dir" / ".." / "run.sh")
        resolved = os.path.realpath(unnormalized)
        assert resolved == str(script.resolve())
        assert os.access(resolved, os.X_OK) is True
        assert os.access(unnormalized, os.X_OK) is False

        # readable=True and writable=True pass via os.access(rv, ...), only executable=True fails.
        path_rw = click.Path(exists=True, resolve_path=True, readable=True, writable=True, executable=False)
        assert path_rw.convert(unnormalized, None, None) == resolved

        path_rwx = click.Path(exists=True, resolve_path=True, readable=True, writable=True, executable=True)
        raised_msg: str | None = None
        try:
            path_rwx.convert(unnormalized, None, None)
        except click.BadParameter as exc:
            raised_msg = exc.message

        assert raised_msg is not None and "is not executable" in raised_msg, (
            f"Expected 'is not executable' failure, got {raised_msg!r}"
        )

    msg = (
        f"[BUG-4 REPRODUCED] Path(exists=True, resolve_path=True, executable=True).convert("
        f"{unnormalized!r}) passed stat/R_OK/W_OK on rv={resolved!r} but failed with {raised_msg!r}"
    )
    print(msg)
    return msg


def repro_bug_5_progressbar_indeterminate_index_error() -> str:
    """BUG-5: ProgressBar.format_bar indexes chars[width] -> IndexError when cos(...) == 1.0."""

    class FakeTTY(io.StringIO):
        def isatty(self) -> bool:
            return True

    tty_buf = FakeTTY()
    bar = click.progressbar(
        (x for x in range(3)),
        file=tty_buf,
        width=10,
        update_min_steps=0,
    )
    # Force elapsed >= 1.0s while pos stays 0 on a zero-step update so
    # time_per_iteration > 0 and cos(0 * time_per_iteration) == 1.0 -> idx == width (10).
    bar.start = bar.last_eta = time.time() - 2.0

    raised_err: IndexError | None = None
    try:
        with bar:
            bar.update(0)
    except IndexError as exc:
        raised_err = exc

    assert raised_err is not None, "Expected IndexError in ProgressBar.format_bar"

    # Also verify exact 2*pi boundary case directly.
    bar2 = click.progressbar((x for x in range(3)), file=FakeTTY(), width=10)
    bar2.pos = 1
    bar2.avg = [2.0 * math.pi]
    try:
        bar2.format_bar()
    except IndexError as exc2:
        assert "out of range" in str(exc2)
    else:
        raise AssertionError("Expected IndexError at pos * time_per_iteration == 2*pi")

    msg = (
        f"[BUG-5 REPRODUCED] Indeterminate click.progressbar(..., width=10, update_min_steps=0) "
        f"crashed in format_bar() with {type(raised_err).__name__}: {raised_err} when "
        f"cos(pos * time_per_iteration) == 1.0 evaluated index to width=10"
    )
    print(msg)
    return msg


def main() -> int:
    _assert_head_import()
    repro_bug_1_atomic_file_overwrites_on_exception()
    repro_bug_2_context_exit_leaks_current_context_on_teardown_error()
    repro_bug_3_fixup_stream_writable_rejects_text_streams()
    repro_bug_4_path_executable_checks_unresolved_value()
    repro_bug_5_progressbar_indeterminate_index_error()
    print("ALL 5 PALLETS/CLICK BUGS DETERMINISTICALLY REPRODUCED ON HEAD")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
