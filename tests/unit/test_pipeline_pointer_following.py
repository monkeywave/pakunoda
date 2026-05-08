"""Tests for Pipeline._synthesize_data_symbols (pointer-following).

Verifies that init_files, init_mm, and swapper_pg_dir are correctly
synthesized by following pointers from init_task when CONFIG_KALLSYMS_ALL=n.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.pipeline import InitTaskResult, Pipeline, _btf_member_offset


# ---------------------------------------------------------------------------
# Stubs
# ---------------------------------------------------------------------------


@dataclass
class _StubFormat:
    """Stub for MemoryDump.format — provides physical_ranges()."""

    phys_start: int = 0

    def physical_ranges(self) -> list[tuple[int, int]]:
        return [(self.phys_start, self.phys_start + 0x1_0000_0000)]


@dataclass
class _StubDump:
    """In-memory MemoryDump stub: only ``read`` and ``format`` are used."""

    data: bytes
    format: _StubFormat = field(default_factory=_StubFormat)

    def read(self, phys_offset: int, size: int) -> bytes:
        end = phys_offset + size
        if phys_offset < 0 or end > len(self.data):
            raise OSError(f"out of range: [{phys_offset}:{end}]")
        return self.data[phys_offset:end]


def _make_btf_type(
    *, id: int, name: str, kind: BTFKind, members: list[BTFMember] | None = None,
) -> BTFType:
    """Build a minimal BTFType for testing."""
    return BTFType(
        id=id, kind=kind, name=name, size=0,
        members=members or [],
    )


def _build_btf_table(types: list[BTFType]) -> BTFTypeTable:
    """Build a BTFTypeTable from a list of types (void inserted at id 0)."""
    void = _make_btf_type(id=0, name="", kind=BTFKind.VOID)
    all_types = [void] + types
    return BTFTypeTable(all_types)


# ---------------------------------------------------------------------------
# _btf_member_offset helper
# ---------------------------------------------------------------------------


class TestBtfMemberOffset:
    """Tests for the _btf_member_offset helper."""

    def test_returns_byte_offset(self) -> None:
        members = [
            BTFMember(name="pid", type_id=1, bit_offset=0),
            BTFMember(name="files", type_id=2, bit_offset=2880),  # 360 bytes
            BTFMember(name="mm", type_id=3, bit_offset=3200),  # 400 bytes
        ]
        ts = _make_btf_type(
            id=1, name="task_struct", kind=BTFKind.STRUCT, members=members,
        )
        table = _build_btf_table([ts])
        assert _btf_member_offset(table, "task_struct", "files") == 360
        assert _btf_member_offset(table, "task_struct", "mm") == 400

    def test_returns_none_for_missing_field(self) -> None:
        members = [BTFMember(name="pid", type_id=1, bit_offset=0)]
        ts = _make_btf_type(
            id=1, name="task_struct", kind=BTFKind.STRUCT, members=members,
        )
        table = _build_btf_table([ts])
        assert _btf_member_offset(table, "task_struct", "files") is None

    def test_returns_none_for_missing_struct(self) -> None:
        table = _build_btf_table([])
        assert _btf_member_offset(table, "task_struct", "files") is None

    def test_skips_bitfields(self) -> None:
        members = [
            BTFMember(name="flags", type_id=1, bit_offset=0, bit_size=8),
        ]
        ts = _make_btf_type(
            id=1, name="task_struct", kind=BTFKind.STRUCT, members=members,
        )
        table = _build_btf_table([ts])
        assert _btf_member_offset(table, "task_struct", "flags") is None


# ---------------------------------------------------------------------------
# _synthesize_data_symbols
# ---------------------------------------------------------------------------

# Layout constants for synthetic dumps.
_TASK_FILES_OFF = 360   # task_struct.files byte offset
_TASK_ACTIVE_MM_OFF = 400  # task_struct.active_mm byte offset
_TASK_MM_OFF = 392      # task_struct.mm byte offset
_MM_PGD_OFF = 48        # mm_struct.pgd byte offset


def _make_standard_btf_table() -> BTFTypeTable:
    """BTF table with task_struct (files, mm, active_mm) and mm_struct (pgd)."""
    task_members = [
        BTFMember(name="pid", type_id=1, bit_offset=0),
        BTFMember(name="files", type_id=2, bit_offset=_TASK_FILES_OFF * 8),
        BTFMember(name="mm", type_id=3, bit_offset=_TASK_MM_OFF * 8),
        BTFMember(name="active_mm", type_id=3, bit_offset=_TASK_ACTIVE_MM_OFF * 8),
    ]
    mm_members = [
        BTFMember(name="mmap", type_id=2, bit_offset=0),
        BTFMember(name="pgd", type_id=2, bit_offset=_MM_PGD_OFF * 8),
    ]
    ts = _make_btf_type(
        id=1, name="task_struct", kind=BTFKind.STRUCT, members=task_members,
    )
    mm = _make_btf_type(
        id=2, name="mm_struct", kind=BTFKind.STRUCT, members=mm_members,
    )
    return _build_btf_table([ts, mm])


def _build_pointer_following_dump(
    *,
    arch: X86_64Arch | AArch64Arch,
    init_task_phys: int,
    delta: int,
    init_files_va: int,
    init_mm_va: int,
    swapper_pg_dir_va: int,
    mm_is_null: bool = True,
    mm_phys_override: int | None = None,
    phys_start: int = 0,
) -> _StubDump:
    """Build a synthetic memory image with pointer chains for following.

    *mm_phys_override* lets callers provide the correct physical address
    of init_mm when it differs from ``init_mm_va - delta`` (e.g. when
    init_mm is in the ARM64 linear mapping with PHYS_OFFSET != 0).
    """
    init_mm_phys = mm_phys_override if mm_phys_override is not None else (init_mm_va - delta)
    size = max(
        init_task_phys + 8192,
        init_mm_phys + 8192,
    )
    buf = bytearray(b"\x00" * size)
    endian = arch.endianness.value
    ptr_fmt = f"{endian}Q" if arch.pointer_size == 8 else f"{endian}I"

    # Write init_task.files = init_files_va (runtime)
    struct.pack_into(ptr_fmt, buf, init_task_phys + _TASK_FILES_OFF, init_files_va)

    # Write init_task.mm = NULL (swapper is kernel thread) or init_mm_va
    mm_val = 0 if mm_is_null else init_mm_va
    struct.pack_into(ptr_fmt, buf, init_task_phys + _TASK_MM_OFF, mm_val)

    # Write init_task.active_mm = init_mm_va
    struct.pack_into(ptr_fmt, buf, init_task_phys + _TASK_ACTIVE_MM_OFF, init_mm_va)

    # Write init_mm.pgd = swapper_pg_dir_va
    struct.pack_into(ptr_fmt, buf, init_mm_phys + _MM_PGD_OFF, swapper_pg_dir_va)

    return _StubDump(data=bytes(buf), format=_StubFormat(phys_start=phys_start))


class TestSynthesizeDataSymbols:
    """Tests for Pipeline._synthesize_data_symbols."""

    def test_synthesizes_all_three_symbols_x86_64(self) -> None:
        """Full chain: init_files + init_mm + swapper_pg_dir on x86_64."""
        arch = X86_64Arch()
        kaslr_shift = 0x1000_0000
        delta = 0xFFFF_8880_0000_0000  # typical x86_64 direct-map delta

        init_task_phys = 0x200_0000
        init_files_va = 0xFFFF_8880_0300_0000 + kaslr_shift
        init_mm_va = 0xFFFF_8880_0280_0000 + kaslr_shift
        swapper_pg_dir_va = 0xFFFF_8880_0100_0000 + kaslr_shift

        dump = _build_pointer_following_dump(
            arch=arch,
            init_task_phys=init_task_phys,
            delta=delta,
            init_files_va=init_files_va,
            init_mm_va=init_mm_va,
            swapper_pg_dir_va=swapper_pg_dir_va,
        )
        btf = _make_standard_btf_table()
        init_result = InitTaskResult(
            va=init_task_phys + delta - kaslr_shift,
            phys=init_task_phys,
            va_to_pa_delta=delta,
        )

        pipeline = Pipeline()
        syms = pipeline._synthesize_data_symbols(
            dump, arch, init_result, kaslr_shift, btf,
        )

        assert "init_files" in syms
        assert syms["init_files"] == init_files_va - kaslr_shift
        assert "init_mm" in syms
        assert syms["init_mm"] == init_mm_va - kaslr_shift
        assert "swapper_pg_dir" in syms
        assert syms["swapper_pg_dir"] == swapper_pg_dir_va - kaslr_shift

    def test_synthesizes_all_three_arm64(self) -> None:
        """Full chain on ARM64 with typical VA layout."""
        arch = AArch64Arch()
        kaslr_shift = 0x4_0000  # 256KB shift (matches debian-12 case)
        delta = 0xFFFF_8000_0800_0000  # typical ARM64

        init_task_phys = 0x4981_8C80
        init_files_va = 0xFFFF_8000_098E_C8C0 + kaslr_shift
        init_mm_va = 0xFFFF_8000_098D_C448 + kaslr_shift
        swapper_pg_dir_va = 0xFFFF_8000_0937_A000 + kaslr_shift

        dump = _build_pointer_following_dump(
            arch=arch,
            init_task_phys=init_task_phys,
            delta=delta,
            init_files_va=init_files_va,
            init_mm_va=init_mm_va,
            swapper_pg_dir_va=swapper_pg_dir_va,
        )
        btf = _make_standard_btf_table()
        init_result = InitTaskResult(
            va=init_task_phys + delta - kaslr_shift,
            phys=init_task_phys,
            va_to_pa_delta=delta,
        )

        pipeline = Pipeline()
        syms = pipeline._synthesize_data_symbols(
            dump, arch, init_result, kaslr_shift, btf,
        )

        assert syms["init_files"] == init_files_va - kaslr_shift
        assert syms["init_mm"] == init_mm_va - kaslr_shift
        assert syms["swapper_pg_dir"] == swapper_pg_dir_va - kaslr_shift

    def test_arm64_active_mm_is_user_mm_fallback_scan(self) -> None:
        """ARM64: active_mm is a user-space mm; falls back to .data scan.

        Reproduces the debian-12-arm64 scenario:
        - active_mm points to a user mm in the linear mapping (0xffff0000…)
          whose pgd is also in the linear map (user page table)
        - The STATIC init_mm lives near init_task in .data with its pgd
          in the kernel-image range (0xffff8000… = swapper_pg_dir)
        - The scan should find init_mm by its unique kernel-image pgd.
        """
        arch = AArch64Arch()
        kaslr_shift = 0x4_0000
        delta = 0xFFFF_8000_0800_0000  # kernel image delta
        PHYS_OFFSET = 0x4000_0000

        init_task_phys = 0x10_0000  # 1 MB

        # init_files in kernel image range
        init_files_va = 0xFFFF_8000_098E_C8C0 + kaslr_shift

        # active_mm → user-space mm in LINEAR MAP
        user_mm_va = 0xFFFF_0000_C4C3_70C0 + kaslr_shift
        # user mm pgd → also linear map (user page table)
        user_pgd_va = 0xFFFF_0000_C4A0_1000 + kaslr_shift
        user_mm_phys = (user_mm_va - 0xFFFF_0000_0000_0000) + PHYS_OFFSET

        # STATIC init_mm in .data, ~800 KB after init_task
        static_init_mm_phys = init_task_phys + 0xC_0000  # +768 KB
        # swapper_pg_dir is in KERNEL-IMAGE range (the unique discriminator)
        swapper_pg_dir_va = 0xFFFF_8000_0937_A000 + kaslr_shift

        # Build a dump large enough for both mm structs
        size = max(user_mm_phys + 8192, static_init_mm_phys + 8192)
        buf = bytearray(b"\x00" * size)
        endian = arch.endianness.value

        # Write init_task.files
        struct.pack_into("<Q", buf, init_task_phys + _TASK_FILES_OFF, init_files_va)
        # Write init_task.mm = NULL, active_mm = user_mm_va
        struct.pack_into("<Q", buf, init_task_phys + _TASK_MM_OFF, 0)
        struct.pack_into("<Q", buf, init_task_phys + _TASK_ACTIVE_MM_OFF, user_mm_va)
        # Write user mm.pgd = user page table (linear map VA)
        struct.pack_into("<Q", buf, user_mm_phys + _MM_PGD_OFF, user_pgd_va)
        # Write STATIC init_mm.pgd = swapper_pg_dir (kernel-image VA)
        struct.pack_into("<Q", buf, static_init_mm_phys + _MM_PGD_OFF, swapper_pg_dir_va)

        dump = _StubDump(data=bytes(buf), format=_StubFormat(phys_start=PHYS_OFFSET))
        btf = _make_standard_btf_table()
        init_result = InitTaskResult(
            va=init_task_phys + delta - kaslr_shift,
            phys=init_task_phys,
            va_to_pa_delta=delta,
        )

        pipeline = Pipeline()
        syms = pipeline._synthesize_data_symbols(
            dump, arch, init_result, kaslr_shift, btf,
        )

        assert "init_files" in syms
        assert syms["init_files"] == init_files_va - kaslr_shift
        # active_mm gave us the user mm (still stored as init_mm)
        assert "init_mm" in syms
        # swapper_pg_dir found via .data scan fallback
        assert "swapper_pg_dir" in syms
        assert syms["swapper_pg_dir"] == swapper_pg_dir_va - kaslr_shift

    def test_null_active_mm_skips_mm_and_pgd(self) -> None:
        """If active_mm is NULL, init_mm and swapper_pg_dir are skipped."""
        arch = X86_64Arch()
        kaslr_shift = 0
        delta = 0xFFFF_8880_0000_0000

        init_task_phys = 0x100_0000
        init_files_va = 0xFFFF_8880_0200_0000

        # Build dump with NULL active_mm
        size = init_task_phys + 8192
        buf = bytearray(b"\x00" * size)
        struct.pack_into("<Q", buf, init_task_phys + _TASK_FILES_OFF, init_files_va)
        # active_mm and mm are zero (NULL)

        dump = _StubDump(data=bytes(buf))
        btf = _make_standard_btf_table()
        init_result = InitTaskResult(
            va=init_task_phys + delta, phys=init_task_phys,
            va_to_pa_delta=delta,
        )

        pipeline = Pipeline()
        syms = pipeline._synthesize_data_symbols(
            dump, arch, init_result, kaslr_shift, btf,
        )

        # init_files should still be synthesized
        assert "init_files" in syms
        # But mm chain should be absent
        assert "init_mm" not in syms
        assert "swapper_pg_dir" not in syms

    def test_missing_btf_fields_graceful(self) -> None:
        """If BTF lacks task_struct.files, returns empty dict gracefully."""
        arch = X86_64Arch()
        # BTF table with no matching struct members
        table = _build_btf_table([])
        init_result = InitTaskResult(
            va=0xFFFF_FFFF_0000_0000, phys=0x100_0000,
            va_to_pa_delta=0xFFFF_8880_0000_0000,
        )

        pipeline = Pipeline()
        syms = pipeline._synthesize_data_symbols(
            _StubDump(data=b"\x00" * 0x200_0000),
            arch, init_result, 0, table,
        )
        assert syms == {}

    def test_non_kernel_va_pointer_rejected(self) -> None:
        """Pointers that aren't kernel VAs are rejected."""
        arch = X86_64Arch()
        init_task_phys = 0x100_0000
        delta = 0xFFFF_8880_0000_0000

        # Write a user-space address into init_task.files
        buf = bytearray(b"\x00" * (init_task_phys + 8192))
        struct.pack_into("<Q", buf, init_task_phys + _TASK_FILES_OFF, 0x7FFF_1234_5678)

        dump = _StubDump(data=bytes(buf))
        btf = _make_standard_btf_table()
        init_result = InitTaskResult(
            va=init_task_phys + delta, phys=init_task_phys,
            va_to_pa_delta=delta,
        )

        pipeline = Pipeline()
        syms = pipeline._synthesize_data_symbols(
            dump, arch, init_result, 0, btf,
        )
        assert "init_files" not in syms

    def test_uses_active_mm_over_mm(self) -> None:
        """Prefers active_mm (non-NULL) over mm (NULL) for kernel threads."""
        arch = X86_64Arch()
        kaslr_shift = 0
        delta = 0xFFFF_8880_0000_0000

        init_task_phys = 0x100_0000
        init_files_va = 0xFFFF_8880_0200_0000
        init_mm_va = 0xFFFF_8880_0300_0000
        swapper_va = 0xFFFF_8880_0050_0000

        dump = _build_pointer_following_dump(
            arch=arch,
            init_task_phys=init_task_phys,
            delta=delta,
            init_files_va=init_files_va,
            init_mm_va=init_mm_va,
            swapper_pg_dir_va=swapper_va,
            mm_is_null=True,  # mm=NULL, active_mm=init_mm_va
        )
        btf = _make_standard_btf_table()
        init_result = InitTaskResult(
            va=init_task_phys + delta, phys=init_task_phys,
            va_to_pa_delta=delta,
        )

        pipeline = Pipeline()
        syms = pipeline._synthesize_data_symbols(
            dump, arch, init_result, kaslr_shift, btf,
        )

        # Should have found init_mm via active_mm
        assert "init_mm" in syms
        assert "swapper_pg_dir" in syms


class TestInitTaskResult:
    """Tests for the InitTaskResult dataclass."""

    def test_is_frozen(self) -> None:
        r = InitTaskResult(va=1, phys=2, va_to_pa_delta=3)
        with pytest.raises(AttributeError):
            r.va = 42  # type: ignore[misc]

    def test_fields(self) -> None:
        r = InitTaskResult(va=0xFF, phys=0x100, va_to_pa_delta=0x200)
        assert r.va == 0xFF
        assert r.phys == 0x100
        assert r.va_to_pa_delta == 0x200
