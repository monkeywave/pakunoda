"""R244: a VA-to-PA delta must be page-aligned to belong to a real mapping.

`synthesize_init_task_va` skips a ``swapper/0`` candidate whose majority delta
is not a multiple of ``arch.page_size``. On a real 6.8.12 dump two stale byte
copies of init_task -- self-consistent list heads pointing at the live struct's
VA, but at unrelated physical addresses -- preceded the real struct in physical
order and were picked. These tests pin the predicate and that end-to-end fix.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from pakunoda import init_task as init_task_module
from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.base import ScanRegion
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.init_task import is_page_mapping_delta, synthesize_init_task_va
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from tests.unit.test_pipeline_validate_init_task import (
    _build_synth_dump_for_va_synthesis,
    _ScanDump,
)

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

_ARCHES: tuple[ArchDefinition, ...] = (X86_64Arch(), AArch64Arch())
_ARCH_IDS = ("x86_64", "aarch64")

_X86_KERNEL_MAP_BASE = 0xFFFF_FFFF_8000_0000
_TWO_MIB = 2 * 1024 * 1024


# ---------------------------------------------------------------------------
# is_page_mapping_delta
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
class TestIsPageMappingDelta:
    """The predicate on its own, against the real architecture classes."""

    def test_aligned_positive_delta_is_a_mapping(self, arch: ArchDefinition) -> None:
        phys_base = 0x0260_0000
        assert is_page_mapping_delta(_X86_KERNEL_MAP_BASE - phys_base, arch)

    def test_aligned_negative_delta_is_a_mapping(self, arch: ArchDefinition) -> None:
        # A VA below its PA (identity-ish low mappings) gives a negative int;
        # Python's modulo must still read it as aligned.
        assert is_page_mapping_delta(-0x0260_0000, arch)
        assert is_page_mapping_delta(-arch.page_size, arch)

    def test_misaligned_by_0x4c0_is_not_a_mapping(self, arch: ArchDefinition) -> None:
        assert not is_page_mapping_delta(_X86_KERNEL_MAP_BASE + 0x4C0, arch)
        assert not is_page_mapping_delta(-0x0260_0000 + 0x4C0, arch)

    def test_misaligned_by_0x1c0_is_not_a_mapping(self, arch: ArchDefinition) -> None:
        assert not is_page_mapping_delta(_X86_KERNEL_MAP_BASE + 0x1C0, arch)
        assert not is_page_mapping_delta(-0x1C0, arch)

    def test_zero_delta_is_a_mapping(self, arch: ArchDefinition) -> None:
        assert is_page_mapping_delta(0, arch)

    def test_two_mib_aligned_delta_is_a_mapping(self, arch: ArchDefinition) -> None:
        assert is_page_mapping_delta(_X86_KERNEL_MAP_BASE - 7 * _TWO_MIB, arch)

    def test_half_page_is_not_a_mapping(self, arch: ArchDefinition) -> None:
        assert not is_page_mapping_delta(arch.page_size // 2, arch)


# ---------------------------------------------------------------------------
# synthesize_init_task_va with stale copies ahead of the live struct
# ---------------------------------------------------------------------------

_PID_OFFSET = 1344
_TASKS_OFFSET = 1800
_COMM_OFFSET = 2208
_PTRACED_OFFSET = 2400
_PTRACE_ENTRY_OFFSET = 2416
_THREAD_GROUP_OFFSET = 2480
_SELF_REF_OFFSETS = (_PTRACED_OFFSET, _PTRACE_ENTRY_OFFSET, _THREAD_GROUP_OFFSET)

# The live struct: page-aligned base, delta 2 MiB-aligned (kernel map base).
_REAL_BASE = 0x0200_0000
_REAL_DELTA = _X86_KERNEL_MAP_BASE
# Two stale copies, lower in physical order. Their bytes are identical to the
# live struct's, so their self-referential heads still name the live VA; the
# delta each implies is off a page boundary by 0x4c0 and 0x1c0 respectively,
# as measured on the 6.8.12 dump.
_DECOY_BASES = (
    _REAL_BASE - 0x0100_0000 - 0x4C0,
    _REAL_BASE - 0x0080_0000 - 0x1C0,
)
# The region `_build_synth_dump_for_va_synthesis` fills around a struct.
_COPY_BEFORE = 4096
_COPY_AFTER = _COMM_OFFSET + 2048
_STEXT = 0xFFFF_FFFF_8100_0000


def _decoy_delta(decoy_base: int) -> int:
    """The VA-to-PA delta a byte copy at *decoy_base* reports."""
    return _REAL_DELTA + (_REAL_BASE - decoy_base)


def _dump_with_stale_copies() -> _ScanDump:
    """The live init_task plus two byte copies of it earlier in physical order."""
    total_size = _REAL_BASE + _COPY_AFTER + 4096
    buf = bytearray(
        _build_synth_dump_for_va_synthesis(
            task_base=_REAL_BASE,
            pid_offset=_PID_OFFSET,
            tasks_offset=_TASKS_OFFSET,
            comm_offset=_COMM_OFFSET,
            self_ref_offsets=_SELF_REF_OFFSETS,
            delta=_REAL_DELTA,
            total_size=total_size,
        )
    )
    live_bytes = bytes(buf[_REAL_BASE - _COPY_BEFORE : _REAL_BASE + _COPY_AFTER])
    for decoy_base in _DECOY_BASES:
        start = decoy_base - _COPY_BEFORE
        buf[start : start + len(live_bytes)] = live_bytes
    return _ScanDump(bytes(buf))


def _task_struct_btf() -> BTFTypeTable:
    """A BTF table naming the offsets the synthetic struct is laid out at."""
    members = [
        BTFMember(name=name, type_id=0, bit_offset=offset * 8)
        for name, offset in (
            ("pid", _PID_OFFSET),
            ("comm", _COMM_OFFSET),
            ("ptraced", _PTRACED_OFFSET),
            ("ptrace_entry", _PTRACE_ENTRY_OFFSET),
            ("thread_group", _THREAD_GROUP_OFFSET),
        )
    ]
    return BTFTypeTable(
        [
            BTFType(id=0, kind=BTFKind.VOID, name=""),
            BTFType(id=1, kind=BTFKind.STRUCT, name="task_struct", members=members),
        ]
    )


def _synthesize(dump: _ScanDump) -> init_task_module.InitTaskResult | None:
    return synthesize_init_task_va(
        dump,
        X86_64Arch(),  # type: ignore[arg-type]
        kaslr_shift=0,
        symbols={"_stext": _STEXT},
        btf_table=_task_struct_btf(),
    )


class TestStaleInitTaskCopies:
    """R244 end to end: the page-aligned live struct beats earlier copies."""

    def test_decoys_precede_the_live_struct_and_are_misaligned(self) -> None:
        arch = X86_64Arch()
        assert all(base < _REAL_BASE for base in _DECOY_BASES)
        assert is_page_mapping_delta(_REAL_DELTA, arch)
        assert _REAL_DELTA % _TWO_MIB == 0
        residues = [_decoy_delta(b) % arch.page_size for b in _DECOY_BASES]
        assert residues == [0x4C0, 0x1C0]

    def test_scan_meets_every_copy_in_physical_order(self) -> None:
        dump = _dump_with_stale_copies()
        hits = [
            off - _COMM_OFFSET
            for off in dump.scan_pattern(
                b"swapper/0\x00",
                [
                    ScanRegion(
                        start=0,
                        end=len(dump),
                        alignment=1,
                        description="t",
                    )
                ],
            )
        ]
        assert hits == [*_DECOY_BASES, _REAL_BASE]

    def test_live_struct_is_chosen(self) -> None:
        result = _synthesize(_dump_with_stale_copies())
        assert result is not None
        assert result.phys == _REAL_BASE
        assert result.va_to_pa_delta == _REAL_DELTA
        assert result.va == X86_64Arch().mask_pointer(_REAL_BASE + _REAL_DELTA)

    def test_without_the_filter_the_first_decoy_wins(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Control: the fixture really does reproduce the 6.8.12 failure."""
        monkeypatch.setattr(
            init_task_module,
            "is_page_mapping_delta",
            lambda _d, _a: True,
        )
        result = _synthesize(_dump_with_stale_copies())
        assert result is not None
        assert result.phys == _DECOY_BASES[0]
        assert result.va_to_pa_delta == _decoy_delta(_DECOY_BASES[0])

    def test_only_misaligned_copies_yields_nothing(self) -> None:
        """With the live struct wiped, the stale copies alone are declined."""
        dump = _dump_with_stale_copies()
        data = bytearray(dump.data)
        comm = _REAL_BASE + _COMM_OFFSET
        data[comm : comm + 10] = b"\xcc" * 10
        assert _synthesize(_ScanDump(bytes(data))) is None
