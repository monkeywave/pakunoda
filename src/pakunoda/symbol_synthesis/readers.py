"""Memory readers (virtual, physical, page-memoised) for the data-symbol synthesis."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from functools import cached_property, partial
from types import MappingProxyType
from typing import TYPE_CHECKING

from pakunoda.core.reads import decode_pointer
from pakunoda.recovery._reads import SegmentIndex, read_phys_or_none

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.translate import VirtualTranslator


#: The most bytes one `_PageMemo` keeps: twice the 32 MiB data window, so one
#: synthesis caches the window whole. Past it pages are not remembered.
_PAGE_MEMO_BYTE_BUDGET = 64 * 1024 * 1024


@dataclass
class _PageMemo:
    """Per-page translations and whole-page bytes for one `_VaReader`.

    Several recoveries read the same data window through one reader, so each
    page is translated and read once. Every regime ``translate`` answers maps
    whole pages, so one translation settles the page; only whole pages read in
    full are remembered as bytes, so a later read is a slice of real dump bytes.
    """

    page_size: int
    byte_budget: int = _PAGE_MEMO_BYTE_BUDGET
    bases: dict[int, int | None] = field(default_factory=dict)
    pages: dict[int, bytes] = field(default_factory=dict)

    def translate(self, va_to_phys: Callable[[int], int | None], va: int) -> int | None:
        """*va_to_phys* (*va*), settled once per page."""
        page, offset = divmod(va, self.page_size)
        if page not in self.bases:
            phys = va_to_phys(va)
            self.bases[page] = None if phys is None else phys - offset
        base = self.bases[page]
        return None if base is None else base + offset

    def cached(self, va: int, length: int) -> bytes | None:
        """The *length* bytes at *va* from a remembered page, or None."""
        page, offset = divmod(va, self.page_size)
        data = self.pages.get(page)
        return None if data is None else data[offset : offset + length]

    def cached_in_one_page(self, va: int, length: int) -> bytes | None:
        """`cached`, but only for a read that does not cross a page boundary.

        Such a read is a single page-bounded piece, so a hit is the reader's
        entire answer and `_VaReader.raw` can return it without walking.
        """
        page, offset = divmod(va, self.page_size)
        if offset + length > self.page_size:
            return None
        data = self.pages.get(page)
        return None if data is None else data[offset : offset + length]

    def remember(self, va: int, data: bytes) -> None:
        """Keep *data* if it is the whole page at *va* and the budget allows."""
        page, offset = divmod(va, self.page_size)
        if offset or len(data) != self.page_size or page in self.pages:
            return
        if self.byte_budget >= len(data):
            self.pages[page] = data
            self.byte_budget -= len(data)


@dataclass(frozen=True)
class _PageRead:
    """One page's share of a `_VaReader.raw` request, located but not yet read."""

    va: int
    phys: int
    length: int
    segment_end: int

    def continues_into(self, following: _PageRead) -> bool:
        """Whether *following* starts where this ends, in the same segment."""
        return (
            following.phys == self.phys + self.length and following.segment_end == self.segment_end
        )


#: `struct` codes for an unsigned word of each pointer size.
_WORD_CODES: Mapping[int, str] = MappingProxyType({4: "I", 8: "Q"})


def _page_spans(va: int, end: int, page_size: int) -> Iterator[tuple[int, int]]:
    """``(start, length)`` of each page-bounded piece of ``[va, end)``, in order."""
    cursor = va
    while cursor < end:
        want = min(page_size - cursor % page_size, end - cursor)
        yield cursor, want
        cursor += want


@dataclass(frozen=True)
class _VaReader:
    """Reads by runtime VA through one translation; every failure is None.

    Binds the dump, the architecture and a translation once, so every recovery
    reads by VA through the same translate-then-read ladder.

    *page_memo*, when given, remembers translations and whole pages for the
    reader's lifetime (`_PageMemo`); without it every read translates afresh.
    """

    dump: MemoryDump
    arch: ArchDefinition
    translate: Callable[[int], int | None]
    read_ptr_phys: Callable[[int], int | None]
    page_memo: _PageMemo | None = None

    @cached_property
    def _segments(self) -> SegmentIndex:
        """The dump's `physical_ranges`, read once per reader."""
        return SegmentIndex.of(self.dump)

    def raw(self, va: int, length: int) -> bytes | None:
        """Up to *length* bytes at *va*, translated page by page.

        Each page is translated on its own, so a read crossing into vmalloc
        memory (module text, symtabs) never runs off its page into an unrelated
        frame. Returns what was read before the first page that does not
        translate or read in full (callers check lengths), or None for nothing.
        Pages that land physically back to back in one segment are fetched with
        one dump read; the bytes are those the page-by-page reads would return.
        A read inside one page the memo remembers is answered from it directly.
        """
        if length <= 0:
            return None
        memo = self.page_memo
        hit = None if memo is None or not memo.pages else memo.cached_in_one_page(va, length)
        if hit:
            return bytes(hit)
        out = bytearray()
        self._flush(self._gather(va, va + length, out), out)
        return bytes(out) if out else None

    def _gather(self, va: int, end: int, out: bytearray) -> list[_PageRead]:
        """Walk ``[va, end)`` page by page into *out*; return the run still to flush.

        A remembered page is appended at once; a located one joins the pending
        run, which is flushed whenever the next page does not continue it. The
        walk stops at the first page that neither is remembered nor locates, at
        a flush that fails, or after a page clipped short by its segment.
        """
        run: list[_PageRead] = []
        for cursor, want in _page_spans(va, end, self.arch.page_size):
            cached = None if self.page_memo is None else self.page_memo.cached(cursor, want)
            piece = None if cached is not None else self._locate(cursor, want)
            if cached is None and piece is None:
                break
            if run and (piece is None or not run[-1].continues_into(piece)):
                flushed, run = self._flush(run, out), []
                if not flushed:
                    break
            if cached is not None:
                out += cached
                continue
            assert piece is not None
            run.append(piece)
            if piece.length < want:
                break
        return run

    def _locate(self, va: int, length: int) -> _PageRead | None:
        """Where *length* bytes at *va* (one page at most) live, clipped at its segment."""
        memo = self.page_memo
        phys = self.translate(va) if memo is None else memo.translate(self.translate, va)
        segment = None if phys is None else self._segments.containing(phys)
        if phys is None or segment is None:
            return None
        return _PageRead(va, phys, min(length, segment[1] - phys), segment[1])

    def _flush(self, run: Sequence[_PageRead], out: bytearray) -> bool:
        """Append *run*'s bytes to *out*; False where a page-by-page read would stop.

        One read covers the run. Should it fail, the pages are read one by one,
        so a span the dump refuses whole still yields every page that reads on
        its own.
        """
        if not run:
            return True
        total = sum(piece.length for piece in run)
        data = read_phys_or_none(self.dump, run[0].phys, total)
        if data is not None and len(data) == total:
            out += data
            self._remember(run, data)
            return True
        for piece in run:
            chunk = read_phys_or_none(self.dump, piece.phys, piece.length)
            if chunk:
                out += chunk
            if len(chunk or b"") < piece.length:
                return False
            self._remember((piece,), chunk or b"")
        return True

    def _remember(self, run: Sequence[_PageRead], data: bytes) -> None:
        """Offer each whole page of *run* (read as *data*) to the page memo."""
        if self.page_memo is None or not self._segments.sorted_disjoint:
            return
        offset = 0
        for piece in run:
            self.page_memo.remember(piece.va, data[offset : offset + piece.length])
            offset += piece.length

    def ptr(self, va: int) -> int | None:
        """The pointer stored at *va*: 0 for NULL, None if unreadable or not kernel.

        NULL is a value here, unlike in `_PhysMemory.ptr`: tree and hash-bucket
        walks read an empty child or bucket as 0 and reserve None for "could not
        read", so collapsing the two would end a walk at its first empty slot.
        """
        return decode_pointer(self.raw(va, self.arch.pointer_size), self.arch)

    def u16(self, va: int) -> int | None:
        """The unsigned 16-bit value at *va*, in the architecture's byte order."""
        return self._unsigned(va, "H", 2)

    def u32(self, va: int) -> int | None:
        """The unsigned 32-bit value at *va*, in the architecture's byte order."""
        return self._unsigned(va, "I", 4)

    def word(self, va: int) -> int | None:
        """The unsigned pointer-sized word at *va*, any value, in the architecture's byte order."""
        size = self.arch.pointer_size
        return self._unsigned(va, _WORD_CODES[size], size)

    def exact(self, va: int, size: int) -> bytes | None:
        """Exactly *size* bytes at *va*, or None if fewer read."""
        data = self.raw(va, size)
        return data if data is not None and len(data) == size else None

    def _unsigned(self, va: int, code: str, width: int) -> int | None:
        raw = self.exact(va, width)
        if raw is None:
            return None
        return int(struct.unpack(f"{self.arch.endianness.value}{code}", raw)[0])


@dataclass(frozen=True)
class _PhysMemory:
    """Validated pointer and u32 reads at physical addresses of one dump."""

    dump: MemoryDump
    arch: ArchDefinition

    def ptr(self, phys: int) -> int | None:
        """Read a pointer at *phys*, mask tags, validate as kernel VA (NULL is None)."""
        return (
            decode_pointer(read_phys_or_none(self.dump, phys, self.arch.pointer_size), self.arch)
            or None
        )

    def u32(self, phys: int) -> int | None:
        """Read a 32-bit unsigned field at *phys*, or None if unreadable.

        No validity test: every u32 is legal, so the caller judges the value,
        and None keeps "could not read" distinct from "read zero".
        """
        try:
            value: int = struct.unpack(
                f"{self.arch.endianness.value}I",
                self.dump.read(phys, 4),
            )[0]
        except Exception:
            return None
        return value


def _phys_reader(dump: MemoryDump) -> Callable[[int, int], bytes | None]:
    """``read(pa, n)`` over *dump*, None instead of raising."""

    def read(phys: int, length: int) -> bytes | None:
        return read_phys_or_none(dump, phys, length)

    return read


def _no_phys_pointer(_phys: int) -> int | None:
    """The physical-pointer slot of a `_VaReader` that only ever reads by VA."""
    return None


def page_memoised_reader(
    dump: MemoryDump,
    arch: ArchDefinition,
    translate: Callable[[int], int | None],
) -> _VaReader:
    """A `_VaReader` over *translate* that remembers pages for its lifetime.

    The public seam for readers built outside this module (`recovery.layout`).
    The reader only reads by VA, so its physical-pointer slot is
    `_no_phys_pointer`.
    """
    return _VaReader(dump, arch, translate, _no_phys_pointer, page_memo=_PageMemo(arch.page_size))


def _page_memo_translator(
    va_to_phys: Callable[[int], int | None],
    page_size: int,
) -> Callable[[int], int | None]:
    """*va_to_phys*, memoised per page for the lifetime of one scan.

    Every regime ``translate`` answers maps whole pages, so the first VA asked
    on a page settles every other VA on it. Build one per scan: a memo that
    outlived the scan would outlive the translator's own state.
    """
    return partial(_PageMemo(page_size).translate, va_to_phys)


def _page_memo_in_image_by_walk(
    translator: VirtualTranslator,
    page_size: int,
) -> Callable[[int], bool]:
    """`VirtualTranslator.in_image_by_walk` with its walks memoised per page.

    The same answer for every *va*, since a walk maps whole pages
    (`_page_memo_translator`). Build it per recovery; the memo must not
    outlive the walker.
    """
    walker, delta = translator.walker, translator.image_delta
    if walker is None or delta is None:
        return translator.in_image_by_walk
    walk = _page_memo_translator(walker.walk, page_size)
    mask = translator.arch.mask_pointer

    def in_image(va: int) -> bool:
        if not translator.in_image_window(va):
            return False
        masked = mask(va)
        walked = walk(masked)
        return walked is None or walked == masked - delta

    return in_image
