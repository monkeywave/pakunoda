"""Render ``docs/reference/thresholds.md`` from the registry in ``thresholds.py``.

Values are imported from the code at render time and source lines are found with
``ast``, so the page cannot drift from what Pakunoda runs with. When
``docs/_tools/measurements.json`` exists, an entry with a ``measurement`` key shows
the measured maximum and the headroom the constant leaves over it. The file holds
``{"measurements": {<key>: {"max": <number>, "n": <kernels measured>, ...}}}``.

Usage: ``python docs/_tools/gen_thresholds.py [--check]``.
"""

from __future__ import annotations

import json
import sys
from typing import TYPE_CHECKING, Any

from _generated import generated_banner, run
from inventory import DOCS_ROOT
from thresholds import GROUP_ORDER, NO_DERIVATION, THRESHOLDS, Resolved, Threshold, resolve

if TYPE_CHECKING:
    from pathlib import Path

PAGE = DOCS_ROOT / "reference" / "thresholds.md"
MEASUREMENTS = DOCS_ROOT / "_tools" / "measurements.json"
REPO_URL = "https://github.com/monkeywave/pakunoda/blob/main"
_BINARY_UNITS = (("GiB", 1 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10))
_HEX_UNITS = frozenset({"VA", "flags"})
_SUFFIXED_UNITS = frozenset({"words", "slots", "bits"})

INTRO = """\
# Thresholds

Pakunoda uses thresholds to limit the search range, the number of matches it keeps
and the amount of agreement it requires. Each row gives the value of a constant,
the decision it affects and the reason for choosing it. The generator reads the
values directly from the code when it builds this page.

The **Basis** column identifies the source of each value. A *kernel* value follows
from the kernel source, while a *measured* value comes from measurements across
a corpus of kernels. For entries marked *code*, the implementation explains the
choice, for example through a probability or cost bound.

For a *heuristic*, the code gives no derivation. The table describes what can
go wrong if the value is too small or too large. To link to a specific row, use
its anchor, for example `thresholds.md#layout-window-cap`.
"""


def format_value(value: int | float, unit: str) -> str:
    """*value* as a reader wants it: binary multiples for bytes, hex for addresses."""
    if isinstance(value, float):
        return f"{value:g}"
    if unit in _HEX_UNITS:
        return f"`{value:#x}`"
    if unit == "bytes":
        for name, size in _BINARY_UNITS:
            if value >= size and value % size == 0:
                return f"{value // size} {name} ({value})"
        return f"{value} bytes"
    if unit == "percent":
        return f"{value} %"
    if unit in _SUFFIXED_UNITS:
        return f"{value} {unit}"
    return str(value)


def load_measurements(path: Path = MEASUREMENTS) -> dict[str, Any]:
    """The ``measurements`` block of the file, or empty when it is absent or unreadable."""
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}
    block = data.get("measurements") if isinstance(data, dict) else None
    return block if isinstance(block, dict) else {}


def measurement_note(entry: Threshold, value: int | float, measurements: dict[str, Any]) -> str:
    """The measured maximum and headroom for *entry*, or "measurement pending"."""
    if entry.measurement is None:
        return ""
    record = _measurement_record(entry, measurements)
    maximum, kernels = record.get("max"), record.get("n")
    if not isinstance(maximum, (int, float)) or not maximum or not isinstance(kernels, int):
        return "Measurement pending."
    shown = format_value(maximum, entry.unit)
    over = (
        f"{kernels} {entry.measurement_arch} kernels"
        if entry.measurement_arch
        else f"{kernels} kernels"
    )
    return f"Measured max {shown} over {over} (headroom ×{value / maximum:.1f})."


def _measurement_record(entry: Threshold, measurements: dict[str, Any]) -> dict[str, Any]:
    record = measurements.get(str(entry.measurement))
    if isinstance(record, dict) and entry.measurement_arch is not None:
        record = record.get("by_arch", {}).get(entry.measurement_arch)
    return record if isinstance(record, dict) else {}


def _constant_cell(entry: Threshold, where: Resolved) -> str:
    if entry.attr is None:
        name = f"literal in `{where.path.rsplit('/', 1)[-1]}`"
    else:
        suffix = "" if entry.index is None else f"[{entry.index}]"
        name = f"`{entry.attr}{suffix}`"
    url = f"{REPO_URL}/src/pakunoda/{where.path}#L{where.line}"
    return f'<a id="{entry.key}"></a>[{name}]({url})'


def _why_cell(entry: Threshold, value: int | float, measurements: dict[str, Any]) -> str:
    # The Basis column and the introduction already explain uncalibrated heuristics.
    parts = [] if entry.reason == NO_DERIVATION and entry.breaks_if else [entry.reason]
    if entry.kernel_link is not None:
        link = entry.kernel_link
        parts.append(f"Kernel: [`{link.identifier}`]({link.url}).")
    note = measurement_note(entry, value, measurements)
    if note:
        parts.append(note)
    if entry.breaks_if:
        parts.append(entry.breaks_if)
    return " ".join(parts)


def _test_cell(entry: Threshold) -> str:
    if entry.test is None:
        return "–"
    return f"[`{entry.test.rsplit('/', 1)[-1]}`]({REPO_URL}/{entry.test})"


def render_row(entry: Threshold, measurements: dict[str, Any]) -> str:
    """One table row for *entry*."""
    where = resolve(entry)
    cells = (
        _constant_cell(entry, where),
        format_value(where.value, entry.unit),
        entry.gates,
        _why_cell(entry, where.value, measurements),
        entry.reason_kind,
        _test_cell(entry),
    )
    return "| " + " | ".join(cell.replace("|", "\\|") for cell in cells) + " |"


def render_group(group: str, measurements: dict[str, Any]) -> list[str]:
    """The ``##`` section for *group*."""
    entries = [entry for entry in THRESHOLDS if entry.group == group]
    return [
        f"## {group}",
        "",
        "| Constant | Value | Gates | Why | Basis | Pinned by |",
        "|---|---|---|---|---|---|",
        *(render_row(entry, measurements) for entry in entries),
        "",
    ]


def render_page(measurements: dict[str, Any]) -> str:
    """The whole thresholds page."""
    lines = [INTRO]
    for group in GROUP_ORDER:
        lines.extend(render_group(group, measurements))
    return generated_banner(__file__) + "\n".join(lines)


def render() -> dict[Path, str]:
    """The page this generator owns, keyed by path."""
    return {PAGE: render_page(load_measurements())}


if __name__ == "__main__":
    sys.exit(run(render, __doc__ or ""))
