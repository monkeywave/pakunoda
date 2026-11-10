"""The two ``.data`` scans step by the architecture's pointer size, not by 8.

``_scan_for_init_mm`` and ``_scan_for_modules_list`` each hardcoded a stride of
8 bytes two lines from an ``arch.pointer_size`` they had already read. On LP64
that is the same number, so nothing was ever wrong on x86_64 or AArch64. On
ILP32 it examines every *other* candidate slot: ``mm_struct`` and
``static LIST_HEAD(modules)`` are pointer-aligned and nothing more, so half the
positions in the window are never looked at.

The defect **fails closed** -- a slot that is never examined yields no symbol,
never a wrong one -- so this is a missing capability rather than a wrong
answer, and the fix widens what an i386 profile can carry.

It is reachable: `pipeline` gates the block on having an ``init_task`` and a
BTF table with no architecture condition, and the corpus now holds a 32-bit BTF
kernel. Measured on ``experiments/dumps/acquired/debian-12_6.1.0-50-686-pae``
(Debian 12, ``6.1.0-50-686-pae``), from its own System.map::

    init_task       0xc1c5f4c0    0 mod 8
    modules         0xc1ce38c4    4 mod 8   <-- never examined at stride 8
    init_mm         0xc1d06700    0 mod 8

Both scans start their window at ``init_task_phys - RADIUS`` with a
power-of-two radius, so a symbol's parity within the window is its parity
relative to ``init_task``. ``modules`` is odd there and ``init_mm`` is even,
which is why the older 2.6.26 i386 image happened to work: both of *its*
symbols land on the even half.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.symbol_synthesis.init_mm_scan import (
    _INIT_MM_SCAN_RADIUS,
    MmStructOffsets,
    _InitMmFrame,
    _scan_for_init_mm,
)
from pakunoda.symbol_synthesis.module_ring import (
    ModuleRingLayout,
    _module_name_len,
    _ModuleRingProbe,
    _scan_for_modules_list,
)
from tests.unit.test_pipeline_pointer_following import _StubDump

if TYPE_CHECKING:
    from collections.abc import Sequence

ARCH = X86_32Arch()
PTR_FMT = "<I"
PTR_SIZE = 4

#: i386 lowmem: ``PAGE_OFFSET`` is ``0xc0000000`` and the kernel image is
#: mapped one-to-one above it, so ``phys = va - PAGE_OFFSET`` inside the image.
DELTA = 0xC000_0000

#: Chosen so that ``init_task`` is 0 mod 8 and the two targets sit at the
#: measured parities from the real image: ``modules`` odd, ``init_mm`` even.
INIT_TASK_PHYS = 0x0100_0000
MODULES_PHYS = INIT_TASK_PHYS + 0x8_43C4  # 4 mod 8, as 0xc1ce38c4 is
INIT_MM_PHYS = INIT_TASK_PHYS + 0x8_4400  # 0 mod 8, as 0xc1d06700 is

MOD_LIST_OFF = 8
MOD_NAME_OFF = 24
MODULE_NAME_LEN = _module_name_len(PTR_SIZE)
ENTRY_PHYS = INIT_TASK_PHYS + 0x20_0000
ENTRY_STRIDE = 0x100


def _va_to_phys(va: int) -> int | None:
    phys = va - DELTA
    return phys if phys >= 0 else None


def _outside_image(va: int) -> bool:
    """Where a real ``struct module`` lives, so the ring walk accepts it."""
    return False


class TestTheStrideIsTheArchitecturesPointerSize:
    """The property the fix rests on, stated as an assertion.

    On every 64-bit architecture ``arch.pointer_size`` is 8, so replacing the
    literal with it cannot change a single slot that was examined before. That
    is the whole argument that x86_64 and AArch64 emission is untouched, and it
    is worth a test rather than a comment.
    """

    def test_lp64_architectures_still_step_by_eight(self) -> None:
        assert X86_64Arch().pointer_size == 8
        assert AArch64Arch().pointer_size == 8

    def test_ilp32_steps_by_four(self) -> None:
        assert X86_32Arch().pointer_size == 4


#: Wide enough for the scan's own read: it asks for ``2 * SCAN_RADIUS`` plus a
#: list_head starting one radius below ``init_task``, and `_StubDump.read`
#: raises rather than truncating, which the scan turns into a bare ``None``.
_MODULES_BUF_SIZE = INIT_TASK_PHYS + 5 * 1024 * 1024


def _build_modules_dump(
    names: Sequence[bytes],
    *,
    sentinel_phys: int = MODULES_PHYS,
) -> _StubDump:
    """A 32-bit ``modules`` sentinel at *sentinel_phys*, with a valid ring."""
    buf = bytearray(_MODULES_BUF_SIZE)
    sentinel_va = sentinel_phys + DELTA
    entries = [ENTRY_PHYS + i * ENTRY_STRIDE for i in range(len(names))]
    first_entry_va = entries[0] + DELTA

    struct.pack_into(PTR_FMT, buf, sentinel_phys, first_entry_va)
    struct.pack_into(PTR_FMT, buf, sentinel_phys + PTR_SIZE, first_entry_va)

    for index, name in enumerate(names):
        last = index == len(names) - 1
        next_va = sentinel_va if last else entries[index + 1] + DELTA
        struct.pack_into(PTR_FMT, buf, entries[index], next_va)
        name_at = entries[index] - MOD_LIST_OFF + MOD_NAME_OFF
        buf[name_at : name_at + len(name) + 1] = name + b"\x00"
    struct.pack_into(PTR_FMT, buf, entries[0] + PTR_SIZE, sentinel_va)
    return _StubDump(data=bytes(buf))


def _scan_modules(dump: _StubDump) -> tuple[int | None, list[str]]:
    causes: list[str] = []
    found = _scan_for_modules_list(
        _ModuleRingProbe.memoized(
            dump, ARCH, _va_to_phys, ModuleRingLayout(MOD_LIST_OFF, MOD_NAME_OFF), _outside_image
        ),
        INIT_TASK_PHYS,
        va_pa_delta=DELTA,
        refusal_sink=causes,
    )
    return found, causes


class TestModulesAtAnOddPointerSlot:
    """The ``modules`` sentinel at ``4 mod 8``, which stride 8 cannot reach."""

    def test_the_fixture_reproduces_the_measured_parity(self) -> None:
        """Guard the fixture itself: the point is the odd slot."""
        window_offset = MODULES_PHYS - (INIT_TASK_PHYS - 4 * 1024 * 1024)
        assert window_offset % 8 == 4
        assert window_offset % 4 == 0
        # And the same arithmetic on the real image's link addresses.
        real = 0xC1CE_38C4 - 0xC1C5_F4C0 + 4 * 1024 * 1024
        assert real % 8 == 4
        assert real % 4 == 0

    def test_the_sentinel_is_found(self) -> None:
        found, causes = _scan_modules(_build_modules_dump([b"ext4", b"crc32c"]))
        assert found == MODULES_PHYS + DELTA
        assert causes == []

    def test_an_even_slot_was_never_the_problem(self) -> None:
        """A sentinel at ``0 mod 8`` is found either way -- the control case.

        This is what a stride of 8 could already reach, and it is why the
        2.6.26 i386 image passed: it pins that the fix did not *move* the
        window, only close its gaps.
        """
        even_phys = INIT_TASK_PHYS + 0x8_43C0
        assert (even_phys - (INIT_TASK_PHYS - 4 * 1024 * 1024)) % 8 == 0
        found, causes = _scan_modules(_build_modules_dump([b"ext4"], sentinel_phys=even_phys))
        assert found == even_phys + DELTA
        assert causes == []


_PGD_OFF = 24
_MM_COUNT_OFF = 40
_MM_USERS_OFF = 44
_MMLIST_OFF = 48
_SWAPPER_PGD_PHYS = 0x0200_0000
_SWAPPER_PGD_VA = _SWAPPER_PGD_PHYS + DELTA


def _build_init_mm_dump(mm_phys: int) -> _StubDump:
    """One ``mm_struct`` at *mm_phys* whose ``pgd`` names ``swapper_pg_dir``."""
    buf = bytearray(INIT_TASK_PHYS + _INIT_MM_SCAN_RADIUS + 0x10_0000)
    struct.pack_into(PTR_FMT, buf, mm_phys + _PGD_OFF, _SWAPPER_PGD_VA)
    struct.pack_into("<i", buf, mm_phys + _MM_COUNT_OFF, 2)
    struct.pack_into("<i", buf, mm_phys + _MM_USERS_OFF, 1)
    mmlist_va = mm_phys + _MMLIST_OFF + DELTA
    struct.pack_into(PTR_FMT, buf, mm_phys + _MMLIST_OFF, mmlist_va)
    struct.pack_into(PTR_FMT, buf, mm_phys + _MMLIST_OFF + PTR_SIZE, mmlist_va)
    return _StubDump(data=bytes(buf))


def _scan_init_mm(dump: _StubDump, mm_phys: int) -> Any:
    return _scan_for_init_mm(
        dump,
        ARCH,
        INIT_TASK_PHYS,
        MmStructOffsets(
            _PGD_OFF, mm_count=_MM_COUNT_OFF, mm_users=_MM_USERS_OFF, mmlist=_MMLIST_OFF
        ),
        frame=_InitMmFrame(image_delta=DELTA, expected_pgd_va=_SWAPPER_PGD_VA),
    )


class TestInitMmAtAnOddPointerSlot:
    """``init_mm`` is even on both corpus i386 images, so this is the guard.

    Nothing in ``mm_struct``'s alignment promises that. It is 8-byte aligned on
    the two images measured and that is luck, not a rule -- the same luck the
    2.6.26 image ran on. A four-byte stride removes the dependence.
    """

    def test_an_odd_mm_struct_is_found(self) -> None:
        odd_phys = INIT_TASK_PHYS + 0x4_0004  # 4 mod 8
        assert (odd_phys - (INIT_TASK_PHYS - _INIT_MM_SCAN_RADIUS)) % 8 == 4
        found = _scan_init_mm(_build_init_mm_dump(odd_phys), odd_phys)
        assert found is not None
        assert found.pgd_va == _SWAPPER_PGD_VA

    def test_an_even_mm_struct_is_still_found(self) -> None:
        even_phys = INIT_TASK_PHYS + 0x4_0000  # 0 mod 8
        found = _scan_init_mm(_build_init_mm_dump(even_phys), even_phys)
        assert found is not None
        assert found.pgd_va == _SWAPPER_PGD_VA
