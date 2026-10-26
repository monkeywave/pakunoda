"""A synthetic kernel image for the name-free ``sys_call_table`` validator tests.

Text sits at physical 0 (one ``-ENOSYS`` stub, many distinct handler
addresses), the search window follows it, and every VA is ``delta + physical``.
Shared by ``test_sys_call_table_name_free.py``, ``test_sys_call_table_compat_rows.py``
and ``test_sys_call_table_name_free_rows.py``.

Import :func:`small_window` into a test module to shrink the 32 MiB search
window to :data:`SPAN` for every test in it (it is an autouse fixture).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery import sys_call_table_name_free as name_free
from pakunoda.recovery.fingerprints import (
    NI_IA32_SYS_CALL_TABLE,
    NI_SYS_CALL_TABLE_X86_64,
    NI_X32_SYS_CALL_TABLE,
)
from pakunoda.recovery.sys_call_table_name_free import NameFreeInputs
from pakunoda.recovery.text_extent import TextExtent
from tests.unit.arch.synthetic_aarch64 import SYS_NI_SYSCALL, ni_syscall_wrapper, words

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

SPAN = 0x100000  # the tests shrink the 32 MiB window to 1 MiB
TEXT_SIZE = 0x10000
X86_DELTA = 0xFFFF_FFFF_8000_0000
ARM_DELTA = 0xFFFF_8000_0800_0000
STUB_OFF = 0x100
INNER_OFF = 0x200
X86_STUB = bytes.fromhex("48c7c0daffffffc3")  # mov rax, -38; ret
ARM_RELEASE = "6.1.0-28-arm64"


@pytest.fixture(autouse=True)
def small_window(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(name_free, "TABLE_SEARCH_SPAN", SPAN)


@dataclass
class FakeDump:
    data: bytearray

    def read(self, phys: int, size: int) -> bytes:
        return bytes(self.data[phys : phys + size])


@dataclass
class SyntheticImage:
    """Text at physical 0, the window after it, VA = delta + physical."""

    arch: ArchDefinition
    delta: int
    release: str
    buf: bytearray = field(default_factory=lambda: bytearray(TEXT_SIZE + SPAN))
    cursor: int = 0x2A0

    @property
    def extent(self) -> TextExtent:
        return TextExtent(self.delta, self.delta + TEXT_SIZE)

    @property
    def stub_va(self) -> int:
        return self.delta + STUB_OFF

    def handler(self, index: int) -> int:
        return self.delta + 0x1000 + 16 * index

    def put(self, phys: int, data: bytes) -> None:
        self.buf[phys : phys + len(data)] = data

    def put_words(self, window_off: int, words: list[int]) -> int:
        """Place *words* at *window_off* past text; return their runtime VA."""
        self.put(TEXT_SIZE + window_off, struct.pack(f"<{len(words)}Q", *words))
        return self.delta + TEXT_SIZE + window_off

    def table(self, stub_slots: frozenset[int] | set[int], length: int, seed: int) -> list[int]:
        """*length* words: N at *stub_slots*, distinct text elsewhere, then a 0 end."""
        return [
            self.stub_va if i in stub_slots else self.delta + 0x1000 + 8 * (seed + i)
            for i in range(length)
        ] + [0]

    def place(self, table: list[int]) -> int:
        """Put *table* at the next free window offset; its runtime VA."""
        base = self.put_words(self.cursor, table)
        self.cursor += 8 * len(table) + 0x100
        return base

    def va_to_phys(self, va: int) -> int | None:
        phys = va - self.delta
        return phys if 0 <= phys < len(self.buf) else None

    def read_code(self, va: int, size: int) -> bytes | None:
        phys = self.va_to_phys(va)
        return None if phys is None else bytes(self.buf[phys : phys + size]) or None

    def inputs(
        self,
        calls: list[int] | None = None,
        *,
        release: str | None = None,
        extent: bool = True,
    ) -> NameFreeInputs:
        """The validator's inputs; *calls* records every text-extent measurement."""
        measured = self.extent if extent else None

        def thunk() -> TextExtent | None:
            if calls is not None:
                calls.append(1)
            return measured

        return NameFreeInputs(
            FakeDump(self.buf),  # type: ignore[arg-type]
            self.arch,
            self.release if release is None else release,
            thunk,
            self.read_code,
            self.va_to_phys,
        )


def x86_image(release: str, stub: bytes = X86_STUB) -> SyntheticImage:
    image = SyntheticImage(X86_64Arch(), X86_DELTA, release)
    image.put(STUB_OFF, stub)
    return image


def arm_image(
    release: str = ARM_RELEASE,
    wrapper: bytes | None = None,
) -> SyntheticImage:
    image = SyntheticImage(AArch64Arch(), ARM_DELTA, release)
    image.put(STUB_OFF, ni_syscall_wrapper(STUB_OFF, INNER_OFF) if wrapper is None else wrapper)
    image.put(INNER_OFF, words(*SYS_NI_SYSCALL))
    return image


# ---------------------------------------------------------------------------
# The x86_64 tables that share one stub N
# ---------------------------------------------------------------------------


def native_x86_table(image: SyntheticImage, version: tuple[int, int], length: int) -> list[int]:
    # 5.4-6.10 also hold the stub at 335 (unpinned); 5.4 holds a handler at 156.
    return image.table(NI_SYS_CALL_TABLE_X86_64.pinned_at(version) | {335}, length, seed=0)


def ia32_table(image: SyntheticImage, version: tuple[int, int], length: int) -> list[int]:
    return image.table(NI_IA32_SYS_CALL_TABLE.pinned_at(version), length, seed=1000)


def x32_table(image: SyntheticImage) -> list[int]:
    # 5.4: the 140 pinned slots, 335 and the unassigned 436-511, x32 calls at 512+.
    # Seed 0, as native: a common call's slot holds the very same handler.
    return image.table(
        NI_X32_SYS_CALL_TABLE.pinned_at((5, 4)) | {335} | set(range(436, 512)), 548, seed=0
    )
