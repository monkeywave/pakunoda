"""The small reader protocols and pointer helpers every recovery shares.

The reader protocols address memory by runtime VA and answer None for every
failure: `ModuleReads` (``ptr`` / ``raw`` / ``u32``), `WordReads` (+ ``word``)
and `HalfwordReads` (+ ``u16``). `PointerMasking` and `KernelVaArch` are the
single architecture questions a helper asks, so a test can pass a stub.

The three pointer contracts differ, and each caller picks one deliberately:

====================  ============  ===========  ==============  ===============
helper                input         NULL         kernel-VA test  failure
====================  ============  ===========  ==============  ===============
``mask_pointer``      int           masked       no              --
`canonical_pointer`   int or None   0            no              None -> 0
`decode_pointer`      bytes         0            yes             None
====================  ============  ===========  ==============  ===============

``arch.mask_pointer`` strips tag bits only, so on arm64 it turns NULL into
``0xff00000000000000``; the other two test NULL before masking.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from collections.abc import Callable

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump


class ModuleReads(Protocol):
    """Memory accessors by runtime VA; every failure is None, NULL is 0."""

    def ptr(self, va: int, /) -> int | None:
        """The pointer at *va* (0 for NULL)."""

    def raw(self, va: int, length: int, /) -> bytes | None:
        """Up to *length* bytes at *va*."""

    def u32(self, va: int, /) -> int | None:
        """The unsigned 32-bit value at *va*."""


class WordReads(ModuleReads, Protocol):
    """`ModuleReads` plus a word read that never refuses a value.

    Separate so a reader bundling only the three base accessors still
    satisfies `ModuleReads`.
    """

    def word(self, va: int, /) -> int | None:
        """The unsigned pointer-sized word at *va* in the dump's byte order.

        Returned as read whatever its value (``~0UL``, a flags word), where
        `ptr` would refuse it as no kernel pointer. None only if unreadable.
        """


class HalfwordReads(ModuleReads, Protocol):
    """`ModuleReads` plus an unsigned 16-bit read."""

    def u16(self, va: int, /) -> int | None:
        """The unsigned 16-bit value at *va*."""


class PointerMasking(Protocol):
    """The one architecture question `canonical_pointer` asks."""

    def mask_pointer(self, value: int) -> int: ...


class KernelVaArch(Protocol):
    """The kernel-VA test, as one architecture question."""

    def is_kernel_va(self, value: int) -> bool: ...


def canonical_pointer(arch: PointerMasking, value: int | None) -> int:
    """*value* through `arch.mask_pointer`, with NULL (and None) kept as 0.

    arm64's mask re-asserts the kernel sign extension on every word, which
    would turn NULL into a kernel address; NULL is a value the rules compare
    on, so it never goes through the mask.
    """
    return arch.mask_pointer(value) if value else 0


def decode_pointer(raw: bytes | None, arch: ArchDefinition) -> int | None:
    """The kernel pointer *raw* holds: 0 for NULL, the masked VA, or None.

    None when *raw* is absent or not exactly one pointer wide, or when the
    value is not a kernel VA. NULL is tested before `mask_pointer` so a NULL
    list terminator never reads as "unreadable". A caller whose contract is
    NULL -> None says so with ``or None``.
    """
    if raw is None or len(raw) != arch.pointer_size:
        return None
    stored = int(struct.unpack(arch.pointer_format, raw)[0])
    if stored == 0:
        return 0
    value = arch.mask_pointer(stored)
    return value if arch.is_kernel_va(value) else None


def read_ptr_at_va(
    va: int,
    read_ptr: Callable[[int], int | None],
    va_to_phys: Callable[[int], int | None],
) -> int | None:
    """The pointer *read_ptr* reads at *va*'s physical address, or None.

    None covers both an untranslatable *va* and whatever *read_ptr* refuses;
    no caller distinguishes them.
    """
    phys = va_to_phys(va)
    return None if phys is None else read_ptr(phys)


def phys_word_reader(
    dump: MemoryDump,
    arch: ArchDefinition,
    *,
    swallow: tuple[type[Exception], ...],
) -> Callable[[int], int | None]:
    """``read(phys)``: the pointer-sized word at a physical address, unmasked, or None.

    *swallow* names the exceptions answered with None; any other propagates,
    so each caller states which failures (past the end, a closed dump) it
    treats as "unreadable".
    """

    def read(phys: int) -> int | None:
        try:
            return int(struct.unpack(arch.pointer_format, dump.read(phys, arch.pointer_size))[0])
        except swallow:
            return None

    return read
