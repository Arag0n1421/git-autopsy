#!/usr/bin/env python3
"""Standalone deterministic reproduction script for Textualize/rich HEAD (7d1483398fac).

Verifies three live cross-history bugs on unpatched HEAD:
- BUG-1: AnsiDecoder.decode / Text.from_ansi erases CRLF-terminated lines & drops pre-CR SGR state (rich/ansi.py)
- BUG-2: Table._get_padding_width under-counts collapse_padding for col 0 & asymmetric left padding (rich/table.py)
- BUG-3: Console.export_svg generates <clipPath> definitions for range(y), omitting final line-{y} (rich/console.py)
"""

from __future__ import annotations

import io
import re
import os
import sys
import tempfile
from pathlib import Path

REPO_ROOT = (Path(os.environ["GIT_AUTOPSY_TARGETS_DIR"]) / "textualize__rich" if os.environ.get("GIT_AUTOPSY_TARGETS_DIR") else ((Path(__file__).resolve().parents[3] / "_savant_targets" / "textualize__rich") if (Path(__file__).resolve().parents[3] / "_savant_targets" / "textualize__rich").is_dir() else (Path(tempfile.gettempdir()) / "git_autopsy_targets" / "textualize__rich")))
sys.path.insert(0, str(REPO_ROOT))

import rich  # noqa: E402
from rich.ansi import AnsiDecoder  # noqa: E402
from rich.console import Console  # noqa: E402
from rich.table import Table  # noqa: E402
from rich.text import Text  # noqa: E402


def repro_bug_1_ansi_crlf_and_cr_style() -> str:
    """BUG-1: Commit 69cee6e1be30 replaced splitlines() with re.split(r'(?<=\\n)', ...) + rstrip('\\n'),
    leaving trailing '\\r' on CRLF lines so decode_line's rsplit('\\r', 1)[-1] erases the entire line,
    and discarding SGR escape codes emitted before intra-line '\\r' carriage returns."""
    crlf_input = "\x1b[32mService online\x1b[0m\r\nListening on :8080\r\n"
    decoded_text = Text.from_ansi(crlf_input)

    decoder = AnsiDecoder()
    cr_line = decoder.decode_line("\x1b[32mDownloading 50%\rDownloading 100%")

    assert decoded_text.plain == "\n\n", (
        f"Expected unpatched HEAD to erase CRLF lines to '\\n\\n', got {decoded_text.plain!r}"
    )
    assert cr_line.plain == "Downloading 100%" and cr_line.spans == [], (
        f"Expected unpatched HEAD to drop pre-CR green SGR span, got spans={cr_line.spans!r}"
    )

    msg = (
        f"[BUG-1 REPRODUCED] rich/ansi.py: Text.from_ansi({crlf_input!r}).plain == {decoded_text.plain!r} "
        f"(expected 'Service online\\nListening on :8080\\n' — 100% of CRLF line text erased!); "
        f"intra-line CR spans={cr_line.spans!r} (expected green Span(0, 16, 'color(2)'))."
    )
    print(msg)
    return msg


def repro_bug_2_table_collapse_padding_width() -> str:
    """BUG-2: Commit 1c5e03eb3202 rewrote Table._get_padding_width to unconditionally set pad_left=0
    before `pad_right = abs(pad_left - pad_right)`, disagreeing with _get_cells.get_padding."""
    console = Console(width=40)

    # 2a) Bordered table with collapse_padding=True, pad_edge=True (default), symmetric padding=(0, 1):
    # Column 0 actually renders left=1 + right=1 = 2 padding cells, but _get_padding_width(0) returns 1.
    bordered = Table(collapse_padding=True, pad_edge=True, padding=(0, 1), show_header=False)
    bordered.add_column(width=4)
    bordered.add_column(width=4)
    bordered.add_row("ABCD", "EFGH")
    with console.capture() as cap_bordered:
        console.print(bordered)
    rendered_bordered = cap_bordered.get()

    # 2b) Grid table with asymmetric left padding=(0, 0, 0, 2):
    # Column 1 actually renders left=max(0, 2-0)=2 padding cells, but _get_padding_width(1) returns 0.
    grid = Table.grid(padding=(0, 0, 0, 2))
    grid.add_column(width=4)
    grid.add_column(width=4)
    grid.add_row("ABCD", "EFGH")
    with console.capture() as cap_grid:
        console.print(grid)
    rendered_grid = cap_grid.get()

    assert bordered._get_padding_width(0) == 1 and "AB…" in rendered_bordered, (
        f"Expected unpatched HEAD col 0 truncation 'AB…', got: {rendered_bordered!r}"
    )
    assert grid._get_padding_width(1) == 0 and rendered_grid == "ABCD  E…\n", (
        f"Expected unpatched HEAD col 1 truncation 'ABCD  E…\\n', got: {rendered_grid!r}"
    )

    body_line = rendered_bordered.splitlines()[1]
    msg = (
        f"[BUG-2 REPRODUCED] rich/table.py: collapse_padding=True, pad_edge=True width=4 row rendered as "
        f"{body_line!r} (_get_padding_width(0)==1 vs actual cell padding 2, truncating 'ABCD' -> 'AB…'); "
        f"asymmetric Table.grid(padding=(0,0,0,2)) rendered as {rendered_grid!r} "
        f"(_get_padding_width(1)==0 vs actual cell padding 2, truncating 'EFGH' -> 'E…')."
    )
    print(msg)
    return msg


def repro_bug_3_export_svg_missing_last_clip_path() -> str:
    """BUG-3: Console.export_svg builds clipPaths for `range(y)` where `y` is the final 0-based line index,
    omitting `<clipPath id='{unique_id}-line-{y}'>` while `<text>` tags on line `y` still reference it."""
    console = Console(record=True, width=24, file=io.StringIO())
    console.print("First line")
    console.print("Final line clipped")
    svg = console.export_svg(unique_id="autopsy")

    defined = set(re.findall(r'<clipPath id="([^"]+)">', svg))
    referenced = set(re.findall(r'clip-path="url\(#([^)]+)\)"', svg))
    dangling = sorted(referenced - defined)

    assert dangling == ["autopsy-line-1"], (
        f"Expected dangling SVG clipPath ['autopsy-line-1'] on unpatched HEAD, got {dangling!r}"
    )

    # Single-line export has y=0 -> range(0) defines ZERO line clipPaths at all!
    console_single = Console(record=True, width=24, file=io.StringIO())
    console_single.print("Only line")
    svg_single = console_single.export_svg(unique_id="single")
    defined_single = set(re.findall(r'<clipPath id="([^"]+)">', svg_single))
    referenced_single = set(re.findall(r'clip-path="url\(#([^)]+)\)"', svg_single))
    dangling_single = sorted(referenced_single - defined_single)
    assert dangling_single == ["single-line-0"], (
        f"Expected dangling ['single-line-0'] on 1-line export_svg, got {dangling_single!r}"
    )

    msg = (
        f"[BUG-3 REPRODUCED] rich/console.py: export_svg() defined clipPaths={sorted(defined)} "
        f"but <text> elements referenced {sorted(referenced)} -> dangling IRI={dangling} "
        f"(1-line export dangling IRI={dangling_single})."
    )
    print(msg)
    return msg


def main() -> int:
    loaded_from = Path(rich.__file__).resolve()
    assert REPO_ROOT.resolve() in loaded_from.parents, (
        f"rich imported from unexpected location: {loaded_from}"
    )
    print(f"Testing Textualize/rich from target clone ({loaded_from.relative_to(REPO_ROOT.parent)})")
    repro_bug_1_ansi_crlf_and_cr_style()
    repro_bug_2_table_collapse_padding_width()
    repro_bug_3_export_svg_missing_last_clip_path()
    print("ALL 3 BUGS DETERMINISTICALLY REPRODUCED ON HEAD.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
