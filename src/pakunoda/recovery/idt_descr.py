"""Recover ``idt_table`` through the IDT descriptor pointer, not a page carve.

``idt_table`` is a page-aligned ``.bss`` array, so a ``CONFIG_KALLSYMS_ALL=n``
table, which keeps text symbols only, never names it -- whatever its linkage
(global until 5.7, ``static`` from 5.8). Nor does ``__ksymtab``: it was never
exported. The kernel still keeps one live pointer to it, though:
``struct desc_ptr idt_descr`` -- a packed ``{u16 size; unsigned long address}``
whose ``size`` is the table size minus one. At boot ``trap_init`` /
``idt_map_in_cea`` maps the table read-only into the fixmap (``FIX_RO_IDT``,
3.10-4.14) or the CPU entry area (``CPU_ENTRY_AREA_RO_IDT``, 4.15+) and rewrites
``idt_descr.address`` to that alias. Translating the alias through the page
tables therefore lands on the physical page of ``idt_table`` itself, and the
image delta maps that page back to the symbol's link-frame-consistent VA.

The decoys are other ``desc_ptr`` instances with the same limit:
``debug_idt_descr`` (3.11-5.7), ``trace_idt_descr`` (3.11-4.13) and friends. Their
tables are byte copies of the live one, so a gate-table check cannot tell them
apart -- but none of them is ever re-pointed at an alias: each points directly
at its own table inside the kernel image. The rule this module enforces:

1. A descriptor survives only if its target translates, the page there passes
   the same gate-table validator the hardware-anchor carve uses, the page maps
   back into the kernel image, and (when runtime text names are supplied) the
   recipe handlers match by name.
2. Survivors whose target lies *outside* the kernel image window (the alias)
   are the only ones that can name ``idt_table``. A direct survivor is a
   debug/trace copy or a stale static initialiser, and is never returned.
3. Exactly one distinct table VA among the alias survivors is returned; none or
   several is a refusal.

Architecture-specific geometry (limit, gate width, stride, handler recipe) is
read from ``hardware_anchors.idt_geometry``; an architecture without one is
refused. Byte order and pointer width come from the `ArchDefinition`; the
kernel-image test is the caller's *in_image* (in practice
`VirtualTranslator.in_image_window`, which prefers a measured image range).
Wired in by `data_symbols._idt_descr_derivation`, which tries this route before
the whole-dump hardware-anchor carve.
"""

from __future__ import annotations

import struct
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.recovery._reads import hex_list
from pakunoda.recovery._scan import WINDOW_CHUNK, iter_window_chunks
from pakunoda.recovery.hardware_anchors import (
    GateTableVerdict,
    IdtGeometry,
    idt_geometry,
    validate_gate_table,
)

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

__all__ = ["recover_idt_table_via_descr"]

ReadBytes = Callable[[int, int], "bytes | None"]
Translate = Callable[[int], "int | None"]

#: tunable -- bytes read from the window per call; bounded so a large ``.data``
#: window never materialises at once. An alias of `_scan.WINDOW_CHUNK`, kept
#: under its own name because it is read at call time (tests monkeypatch it).
_SCAN_CHUNK = WINDOW_CHUNK

#: tunable -- recipe vectors that must confirm by name when any are checkable.
_MIN_CONFIRMED_HANDLERS = 2


@dataclass(frozen=True)
class _Memory:
    """The memory views the recovery needs, bundled for passing around."""

    read_window_bytes: ReadBytes
    translate: Translate
    read_phys: ReadBytes
    image_va_for_phys: Translate
    in_image: Callable[[int], bool]


@dataclass(frozen=True)
class _Survivor:
    """A descriptor whose target resolved to a validated in-image gate table."""

    descriptor_va: int
    target_va: int
    table_va: int
    via_alias: bool


def recover_idt_table_via_descr(
    *,
    arch: ArchDefinition,
    window: tuple[int, int],
    read_window_bytes: ReadBytes,
    translate: Translate,
    read_phys: ReadBytes,
    image_va_for_phys: Translate,
    in_image: Callable[[int], bool],
    text_names: Mapping[str, int] | None,
) -> tuple[int | None, str]:
    """Return ``(idt_table_va, evidence)`` or ``(None, refusal_reason)``.

    *window* is the half-open VA range ``[lo, hi)`` scanned for the descriptor
    (typically ``.data``/``.rodata``), read through *read_window_bytes(va, n)*.
    *translate* walks the page tables VA -> PA; *read_phys(pa, n)* reads RAM;
    *image_va_for_phys* maps a PA back to its kernel-image VA (None outside the
    image regime); *in_image* says whether a VA lies in the kernel image.
    *text_names* are runtime-frame text symbols used for the optional
    handler-name confirmation.
    """
    geometry = idt_geometry(arch)
    if geometry is None:
        return None, f"no IDT on this architecture ({arch.name})"
    memory = _Memory(read_window_bytes, translate, read_phys, image_va_for_phys, in_image)
    rejections: Counter[str] = Counter()
    survivors: list[_Survivor] = []
    for descriptor_va, target in _iter_descriptors(arch, geometry, window, memory):
        outcome = _resolve(arch, geometry, memory, text_names, target)
        if isinstance(outcome, str):
            rejections[outcome] += 1
        else:
            survivors.append(_Survivor(descriptor_va, target, *outcome))
    return _select(survivors, rejections)


# ── window scan ──────────────────────────────────────────────────────────────


def _iter_descriptors(
    arch: ArchDefinition,
    geometry: IdtGeometry,
    window: tuple[int, int],
    memory: _Memory,
) -> Iterator[tuple[int, int]]:
    """Yield ``(descriptor_va, target_va)`` for every plausible descriptor."""
    needle = struct.pack(arch.struct_format("H"), geometry.desc_limit)
    desc_size = len(needle) + arch.pointer_size
    chunks = iter_window_chunks(
        window, desc_size - 1, memory.read_window_bytes, 1, chunk=_SCAN_CHUNK
    )
    for chunk_va, buf in chunks:
        yield from _descriptors_in_chunk(arch, geometry, buf, chunk_va, needle)


def _descriptors_in_chunk(
    arch: ArchDefinition,
    geometry: IdtGeometry,
    buf: bytes,
    chunk_va: int,
    needle: bytes,
) -> Iterator[tuple[int, int]]:
    """Yield descriptors whose limit starts inside this chunk's own span.

    Hits in the trailing overlap belong to the next chunk, so each descriptor
    is yielded exactly once.
    """
    ptr_size = arch.pointer_size
    pos = buf.find(needle)
    while 0 <= pos < _SCAN_CHUNK and pos + len(needle) + ptr_size <= len(buf):
        va = chunk_va + pos
        if va % geometry.desc_alignment == 0:
            target = int(struct.unpack_from(arch.pointer_format, buf, pos + len(needle))[0])
            if arch.is_kernel_va(target):
                yield va, target
        pos = buf.find(needle, pos + 1)


# ── candidate resolution ─────────────────────────────────────────────────────


def _resolve(
    arch: ArchDefinition,
    geometry: IdtGeometry,
    memory: _Memory,
    text_names: Mapping[str, int] | None,
    target: int,
) -> tuple[int, bool] | str:
    """Return ``(table_va, via_alias)`` for a good target, else a reason."""
    if target % arch.page_size:
        return "target not page-aligned"
    phys = memory.translate(target)
    if phys is None:
        return "target untranslatable"
    raw = memory.read_phys(phys, geometry.table_size)
    verdict = None if raw is None else validate_gate_table(raw, arch)
    if verdict is None:
        return "page is not a gate table"
    table_va = memory.image_va_for_phys(phys)
    if table_va is None or table_va % arch.page_size or not memory.in_image(table_va):
        return "page not in the kernel image"
    mismatch = _handler_mismatch(arch, geometry, verdict, text_names)
    if mismatch is not None:
        return mismatch
    return table_va, not memory.in_image(target)


def _handler_mismatch(
    arch: ArchDefinition,
    geometry: IdtGeometry,
    verdict: GateTableVerdict,
    text_names: Mapping[str, int] | None,
) -> str | None:
    """Return a reason when the recipe handlers contradict *text_names*.

    A recipe vector is checkable when any of its names is in *text_names*; a
    checkable vector must match one of them exactly. With no checkable vector
    (e.g. an unknown naming scheme) confirmation is skipped; with some, at least
    `_MIN_CONFIRMED_HANDLERS` must confirm.
    """
    if not text_names:
        return None
    confirmed = 0
    for vector, names in geometry.handler_recipe:
        expected = {arch.mask_pointer(text_names[n]) for n in names if n in text_names}
        if not expected:
            continue
        handler = verdict.handlers[vector]
        if handler is None or arch.mask_pointer(handler) not in expected:
            return f"handler name mismatch at vector {vector}"
        confirmed += 1
    if 0 < confirmed < _MIN_CONFIRMED_HANDLERS:
        return "too few handlers confirmable by name"
    return None


# ── selection ────────────────────────────────────────────────────────────────


def _select(survivors: list[_Survivor], rejections: Counter[str]) -> tuple[int | None, str]:
    """Apply the alias-only, unique-table rule to the surviving descriptors."""
    if not survivors:
        return None, f"no descriptor survived ({_describe(rejections)})"
    aliased = [s for s in survivors if s.via_alias]
    if not aliased:
        return None, (
            f"{len(survivors)} descriptor(s) point directly into the image and "
            "none through the read-only alias; a direct table may be a "
            "debug/trace copy"
        )
    tables = sorted({s.table_va for s in aliased})
    if len(tables) > 1:
        listing = hex_list(tables)
        return None, f"ambiguous: alias descriptors reach tables {listing}"
    winner = aliased[0]
    return tables[0], (
        f"idt_descr at {winner.descriptor_va:#x} -> alias {winner.target_va:#x} "
        f"-> idt_table {tables[0]:#x} ({len(aliased)} alias, "
        f"{len(survivors) - len(aliased)} direct descriptor(s))"
    )


def _describe(rejections: Counter[str]) -> str:
    """Summarise why every descriptor was rejected."""
    if not rejections:
        return "no descriptor in window"
    return "; ".join(f"{reason}: {n}" for reason, n in sorted(rejections.items()))
