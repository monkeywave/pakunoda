"""Tests for synthesize_data_symbols (pointer-following).

Verifies that init_files, init_mm, and swapper_pg_dir are correctly
synthesized by following pointers from init_task when CONFIG_KALLSYMS_ALL=n.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from unittest.mock import patch

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.data_symbols import (
    _INIT_MM_SCAN_RADIUS,
    FINGERPRINTS_NO_SYMBOLS_WARNING,
    INIT_MM_UNCONFIRMED_WARNING,
    INIT_MM_WITHDRAWN_WARNING,
    MODULES_AMBIGUOUS_WARNING,
    SWAPPER_PG_DIR_DECLINED_WARNING,
    SYNTHESIZABLE_SYMBOLS,
    _follow_nsproxy_to_init_net,
    _scan_for_kernel_pgd,
    _scan_for_modules_list,
    synthesize_data_symbols,
)
from pakunoda.init_task import InitTaskResult, btf_member_offset
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.pipeline import (
    _apply_symbol_aliases,
    _symbols_absent_entirely,
    _symbols_needing_recovery,
    _synthesizable_here,
)
from pakunoda.recovery.fingerprints import TABLE_SIGNATURES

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
    *,
    id: int,  # noqa: A002 - mirrors BTFType.id; every caller passes id=
    name: str,
    kind: BTFKind,
    members: list[BTFMember] | None = None,
) -> BTFType:
    """Build a minimal BTFType for testing."""
    return BTFType(
        id=id,
        kind=kind,
        name=name,
        size=0,
        members=members or [],
    )


def _build_btf_table(types: list[BTFType]) -> BTFTypeTable:
    """Build a BTFTypeTable from a list of types (void inserted at id 0)."""
    void = _make_btf_type(id=0, name="", kind=BTFKind.VOID)
    all_types = [void] + types
    return BTFTypeTable(all_types)


# ---------------------------------------------------------------------------
# btf_member_offset helper
# ---------------------------------------------------------------------------


class TestBtfMemberOffset:
    """Tests for the btf_member_offset helper."""

    def test_returns_byte_offset(self) -> None:
        members = [
            BTFMember(name="pid", type_id=1, bit_offset=0),
            BTFMember(name="files", type_id=2, bit_offset=2880),  # 360 bytes
            BTFMember(name="mm", type_id=3, bit_offset=3200),  # 400 bytes
        ]
        ts = _make_btf_type(
            id=1,
            name="task_struct",
            kind=BTFKind.STRUCT,
            members=members,
        )
        table = _build_btf_table([ts])
        assert btf_member_offset(table, "task_struct", "files") == 360
        assert btf_member_offset(table, "task_struct", "mm") == 400

    def test_returns_none_for_missing_field(self) -> None:
        members = [BTFMember(name="pid", type_id=1, bit_offset=0)]
        ts = _make_btf_type(
            id=1,
            name="task_struct",
            kind=BTFKind.STRUCT,
            members=members,
        )
        table = _build_btf_table([ts])
        assert btf_member_offset(table, "task_struct", "files") is None

    def test_returns_none_for_missing_struct(self) -> None:
        table = _build_btf_table([])
        assert btf_member_offset(table, "task_struct", "files") is None

    def test_skips_bitfields(self) -> None:
        members = [
            BTFMember(name="flags", type_id=1, bit_offset=0, bit_size=8),
        ]
        ts = _make_btf_type(
            id=1,
            name="task_struct",
            kind=BTFKind.STRUCT,
            members=members,
        )
        table = _build_btf_table([ts])
        assert btf_member_offset(table, "task_struct", "flags") is None


# ---------------------------------------------------------------------------
# synthesize_data_symbols
# ---------------------------------------------------------------------------

# Layout constants for synthetic dumps.
_TASK_FILES_OFF = 360  # task_struct.files byte offset
_TASK_ACTIVE_MM_OFF = 400  # task_struct.active_mm byte offset
_TASK_MM_OFF = 392  # task_struct.mm byte offset
_MM_PGD_OFF = 48  # mm_struct.pgd byte offset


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
        id=1,
        name="task_struct",
        kind=BTFKind.STRUCT,
        members=task_members,
    )
    mm = _make_btf_type(
        id=2,
        name="mm_struct",
        kind=BTFKind.STRUCT,
        members=mm_members,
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
    """Tests for synthesize_data_symbols."""

    def test_synthesizes_all_three_symbols_x86_64(self) -> None:
        """Full chain: init_files + init_mm + swapper_pg_dir on x86_64.

        The layout below is the real x86_64 one, and this fixture used to model
        an ARM64 one wearing an `X86_64Arch`: `delta` was the direct-map base,
        and `swapper_pg_dir` was placed at `0xFFFF_8880_0100_0000` under a
        comment calling it kernel-image range. On x86_64 that address is the
        *direct map*; the image begins at `__START_KERNEL_map`,
        `0xFFFF_FFFF_8000_0000`. The old arrangement passed only because the
        floor being compared against was an ARM64 literal applied to every
        64-bit architecture -- the defect `core.translate` fixes.

        Corrected: init_task and swapper_pg_dir are statically linked and live
        in the image; init_files and init_mm are slab objects reached through
        the direct map, which is why `mm_phys_override` is now needed.
        """
        arch = X86_64Arch()
        kaslr_shift = 0x0200_0000
        delta = 0xFFFF_FFFF_8000_0000  # __START_KERNEL_map, phys_base = 0

        init_task_phys = 0x0100_0000
        init_mm_phys = 0x0028_0000
        init_files_va = 0xFFFF_8880_0030_0000
        init_mm_va = 0xFFFF_8880_0000_0000 + init_mm_phys
        swapper_pg_dir_va = 0xFFFF_FFFF_8140_0000

        dump = _build_pointer_following_dump(
            arch=arch,
            init_task_phys=init_task_phys,
            delta=delta,
            init_files_va=init_files_va,
            init_mm_va=init_mm_va,
            swapper_pg_dir_va=swapper_pg_dir_va,
            mm_phys_override=init_mm_phys,
        )
        btf = _make_standard_btf_table()
        init_result = InitTaskResult(
            va=init_task_phys + delta - kaslr_shift,
            phys=init_task_phys,
            va_to_pa_delta=delta,
        )

        syms = synthesize_data_symbols(
            dump,
            arch,
            init_result,
            kaslr_shift,
            btf,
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

        syms = synthesize_data_symbols(
            dump,
            arch,
            init_result,
            kaslr_shift,
            btf,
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
        - The scan finds that mm_struct, but nothing here confirms it: no
          vmcoreinfo publishes swapper_pg_dir, so the scan can only rank.
          Neither symbol may therefore be published, and the borrowed
          active_mm value must be withdrawn rather than left standing.
        """
        arch = AArch64Arch()
        kaslr_shift = 0x4_0000
        delta = 0xFFFF_8000_0800_0000  # kernel image delta
        phys_offset = 0x4000_0000

        init_task_phys = 0x10_0000  # 1 MB

        # init_files in kernel image range
        init_files_va = 0xFFFF_8000_098E_C8C0 + kaslr_shift

        # active_mm → user-space mm in LINEAR MAP
        user_mm_va = 0xFFFF_0000_C4C3_70C0 + kaslr_shift
        # user mm pgd → also linear map (user page table)
        user_pgd_va = 0xFFFF_0000_C4A0_1000 + kaslr_shift
        user_mm_phys = (user_mm_va - 0xFFFF_0000_0000_0000) + phys_offset

        # STATIC init_mm in .data, ~800 KB after init_task
        static_init_mm_phys = init_task_phys + 0xC_0000  # +768 KB
        # swapper_pg_dir is in KERNEL-IMAGE range (the unique discriminator)
        swapper_pg_dir_va = 0xFFFF_8000_0937_A000 + kaslr_shift

        # Build a dump large enough for both mm structs
        size = max(user_mm_phys + 8192, static_init_mm_phys + 8192)
        buf = bytearray(b"\x00" * size)

        # Write init_task.files
        struct.pack_into("<Q", buf, init_task_phys + _TASK_FILES_OFF, init_files_va)
        # Write init_task.mm = NULL, active_mm = user_mm_va
        struct.pack_into("<Q", buf, init_task_phys + _TASK_MM_OFF, 0)
        struct.pack_into("<Q", buf, init_task_phys + _TASK_ACTIVE_MM_OFF, user_mm_va)
        # Write user mm.pgd = user page table (linear map VA)
        struct.pack_into("<Q", buf, user_mm_phys + _MM_PGD_OFF, user_pgd_va)
        # Write STATIC init_mm.pgd = swapper_pg_dir (kernel-image VA)
        struct.pack_into("<Q", buf, static_init_mm_phys + _MM_PGD_OFF, swapper_pg_dir_va)

        dump = _StubDump(data=bytes(buf), format=_StubFormat(phys_start=phys_offset))
        btf = _make_standard_btf_table()
        init_result = InitTaskResult(
            va=init_task_phys + delta - kaslr_shift,
            phys=init_task_phys,
            va_to_pa_delta=delta,
        )

        refusals: dict[str, str] = {}
        syms = synthesize_data_symbols(
            dump,
            arch,
            init_result,
            kaslr_shift,
            btf,
            refusal_sink=refusals,
        )

        assert "init_files" in syms
        assert syms["init_files"] == init_files_va - kaslr_shift

        # Neither symbol is published, and the refusals pin *why* -- absence
        # alone would also pass if the scan had simply broken, which would
        # leave this fixture's 30 lines of planted mm_struct unexercised.
        assert "init_mm" not in syms
        assert "swapper_pg_dir" not in syms

        # The scan reached the planted mm_struct: the cause names its pgd,
        # which is the value that goes on to the walker as a hint.
        static_init_mm_va = static_init_mm_phys + delta
        cause = INIT_MM_UNCONFIRMED_WARNING.format(
            1,
            static_init_mm_va,
            swapper_pg_dir_va,
            0xC_0000,
        )
        assert refusals["swapper_pg_dir"] == (SWAPPER_PG_DIR_DECLINED_WARNING.format(cause))
        # active_mm borrowed a user mm, so this is the withdrawal branch
        # rather than the never-borrowed one.
        assert refusals["init_mm"] == INIT_MM_WITHDRAWN_WARNING.format(
            user_mm_va - kaslr_shift,
        )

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
            va=init_task_phys + delta,
            phys=init_task_phys,
            va_to_pa_delta=delta,
        )

        syms = synthesize_data_symbols(
            dump,
            arch,
            init_result,
            kaslr_shift,
            btf,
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
            va=0xFFFF_FFFF_0000_0000,
            phys=0x100_0000,
            va_to_pa_delta=0xFFFF_8880_0000_0000,
        )

        syms = synthesize_data_symbols(
            _StubDump(data=b"\x00" * 0x200_0000),
            arch,
            init_result,
            0,
            table,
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
            va=init_task_phys + delta,
            phys=init_task_phys,
            va_to_pa_delta=delta,
        )

        syms = synthesize_data_symbols(
            dump,
            arch,
            init_result,
            0,
            btf,
        )
        assert "init_files" not in syms

    def test_uses_active_mm_over_mm(self) -> None:
        """Prefers active_mm (non-NULL) over mm (NULL) for kernel threads."""
        arch = X86_64Arch()
        kaslr_shift = 0
        delta = 0xFFFF_FFFF_8000_0000  # __START_KERNEL_map, phys_base = 0

        init_task_phys = 0x0100_0000
        init_mm_phys = 0x0030_0000
        init_files_va = 0xFFFF_8880_0020_0000
        init_mm_va = 0xFFFF_8880_0000_0000 + init_mm_phys
        swapper_va = 0xFFFF_FFFF_8050_0000

        dump = _build_pointer_following_dump(
            arch=arch,
            init_task_phys=init_task_phys,
            delta=delta,
            init_files_va=init_files_va,
            init_mm_va=init_mm_va,
            swapper_pg_dir_va=swapper_va,
            mm_is_null=True,  # mm=NULL, active_mm=init_mm_va
            mm_phys_override=init_mm_phys,
        )
        btf = _make_standard_btf_table()
        init_result = InitTaskResult(
            va=init_task_phys + delta,
            phys=init_task_phys,
            va_to_pa_delta=delta,
        )

        syms = synthesize_data_symbols(
            dump,
            arch,
            init_result,
            kaslr_shift,
            btf,
        )

        # Should have found init_mm via active_mm
        assert "init_mm" in syms
        assert "swapper_pg_dir" in syms


def _make_btf_table_without_mm_pgd() -> BTFTypeTable:
    """Same as `_make_standard_btf_table`, but `mm_struct` has no `pgd` member.

    Makes `btf_member_offset(btf_table, "mm_struct", "pgd")` return None, so
    the `active_mm`-derived `pgd_off` is None and the `.data` scan-fallback
    branch in `synthesize_data_symbols` is never entered.
    """
    task_members = [
        BTFMember(name="pid", type_id=1, bit_offset=0),
        BTFMember(name="files", type_id=2, bit_offset=_TASK_FILES_OFF * 8),
        BTFMember(name="mm", type_id=3, bit_offset=_TASK_MM_OFF * 8),
        BTFMember(name="active_mm", type_id=3, bit_offset=_TASK_ACTIVE_MM_OFF * 8),
    ]
    mm_members = [
        BTFMember(name="mmap", type_id=2, bit_offset=0),
        # deliberately no "pgd" member
    ]
    ts = _make_btf_type(
        id=1,
        name="task_struct",
        kind=BTFKind.STRUCT,
        members=task_members,
    )
    mm = _make_btf_type(
        id=2,
        name="mm_struct",
        kind=BTFKind.STRUCT,
        members=mm_members,
    )
    return _build_btf_table([ts, mm])


class TestVmcoreinfoPgdFallbackAnchor:
    """R30: a vmcoreinfo-published ``swapper_pg_dir`` must reach
    `_build_verified_walker` as a fallback anchor -- the walker `modules` and
    `module_kset` depend on -- independent of whether the `active_mm`
    `.data`-scan branch runs. Nothing in the suite called
    `synthesize_data_symbols` with a `vmcoreinfo` publishing `swapper_pg_dir`
    before this, so deleting the R30 wiring left the whole test suite green.
    """

    def test_expected_pgd_va_is_forwarded_as_fallback_anchor(self) -> None:
        """The call-site wiring: `reshift_va(published, kaslr_shift)` reaches
        `_build_verified_walker` as `fallback_anchors`, unmodified -- and is
        empty when vmcoreinfo publishes nothing.
        """
        arch = X86_64Arch()
        kaslr_shift = 0x0200_0000
        delta = 0xFFFF_FFFF_8000_0000  # __START_KERNEL_map, phys_base = 0

        init_task_phys = 0x0100_0000
        init_mm_phys = 0x0028_0000
        init_files_va = 0xFFFF_8880_0030_0000
        init_mm_va = 0xFFFF_8880_0000_0000 + init_mm_phys
        swapper_pg_dir_va = 0xFFFF_FFFF_8140_0000

        dump = _build_pointer_following_dump(
            arch=arch,
            init_task_phys=init_task_phys,
            delta=delta,
            init_files_va=init_files_va,
            init_mm_va=init_mm_va,
            swapper_pg_dir_va=swapper_pg_dir_va,
            mm_phys_override=init_mm_phys,
        )
        btf = _make_standard_btf_table()
        init_result = InitTaskResult(
            va=init_task_phys + delta - kaslr_shift,
            phys=init_task_phys,
            va_to_pa_delta=delta,
        )
        published_pgd_link_frame = 0xFFFF_FFFF_8130_0000
        vmcoreinfo = VMCoreinfoFacts(
            osrelease="6.1.0-28-amd64",
            kernel_offset=kaslr_shift,
            symbols={"swapper_pg_dir": published_pgd_link_frame},
            numbers={},
            page_size=None,
            cross_validated=True,
            compared_symbols=1,
        )
        expected_pgd_va = arch.reshift_va(published_pgd_link_frame, kaslr_shift)

        with patch(
            "pakunoda.symbol_synthesis.translation._build_verified_walker",
            return_value=None,
        ) as mock_build:
            synthesize_data_symbols(
                dump,
                arch,
                init_result,
                kaslr_shift,
                btf,
                vmcoreinfo=vmcoreinfo,
            )

        assert mock_build.call_args.kwargs["fallback_anchors"] == [
            ("vmcoreinfo swapper_pg_dir", expected_pgd_va),
        ]

        # Negative case: no published swapper_pg_dir means no fallback anchor.
        with patch(
            "pakunoda.symbol_synthesis.translation._build_verified_walker",
            return_value=None,
        ) as mock_build_no_vmcoreinfo:
            synthesize_data_symbols(
                dump,
                arch,
                init_result,
                kaslr_shift,
                btf,
                vmcoreinfo=None,
            )

        assert mock_build_no_vmcoreinfo.call_args.kwargs["fallback_anchors"] == []

    def test_forwarded_even_when_btf_lacks_mm_struct_pgd(self) -> None:
        """The reason the computation was hoisted above the `active_mm`
        scan-fallback branch: with no BTF `mm_struct.pgd`, `pgd_off` is None,
        the `.data` scan is never entered, and Test 1 alone would not prove
        the fallback anchor still reaches the walker in that case.
        """
        arch = X86_64Arch()
        kaslr_shift = 0x0200_0000
        delta = 0xFFFF_FFFF_8000_0000

        init_task_phys = 0x0100_0000
        init_mm_phys = 0x0028_0000
        init_files_va = 0xFFFF_8880_0030_0000
        init_mm_va = 0xFFFF_8880_0000_0000 + init_mm_phys
        # Written into the dump but never read: no BTF pgd_off to read it with.
        swapper_pg_dir_va = 0xFFFF_FFFF_8140_0000

        dump = _build_pointer_following_dump(
            arch=arch,
            init_task_phys=init_task_phys,
            delta=delta,
            init_files_va=init_files_va,
            init_mm_va=init_mm_va,
            swapper_pg_dir_va=swapper_pg_dir_va,
            mm_phys_override=init_mm_phys,
        )
        btf = _make_btf_table_without_mm_pgd()
        assert btf_member_offset(btf, "mm_struct", "pgd") is None

        init_result = InitTaskResult(
            va=init_task_phys + delta - kaslr_shift,
            phys=init_task_phys,
            va_to_pa_delta=delta,
        )
        published_pgd_link_frame = 0xFFFF_FFFF_8130_0000
        vmcoreinfo = VMCoreinfoFacts(
            osrelease="6.1.0-28-amd64",
            kernel_offset=kaslr_shift,
            symbols={"swapper_pg_dir": published_pgd_link_frame},
            numbers={},
            page_size=None,
            cross_validated=True,
            compared_symbols=1,
        )
        expected_pgd_va = arch.reshift_va(published_pgd_link_frame, kaslr_shift)

        with patch(
            "pakunoda.symbol_synthesis.translation._build_verified_walker",
            return_value=None,
        ) as mock_build:
            synthesize_data_symbols(
                dump,
                arch,
                init_result,
                kaslr_shift,
                btf,
                vmcoreinfo=vmcoreinfo,
            )

        assert mock_build.call_args.kwargs["fallback_anchors"] == [
            ("vmcoreinfo swapper_pg_dir", expected_pgd_va),
        ]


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


# ---------------------------------------------------------------------------
# _follow_nsproxy_to_init_net
# ---------------------------------------------------------------------------

# Field offsets for nsproxy pointer chain tests.
_TASK_NSPROXY_OFF = 500  # task_struct.nsproxy byte offset
_NSPROXY_NET_NS_OFF = 40  # nsproxy.net_ns byte offset


def _make_nsproxy_btf_table() -> BTFTypeTable:
    """BTF table with task_struct (nsproxy) and nsproxy (net_ns)."""
    task_members = [
        BTFMember(name="pid", type_id=1, bit_offset=0),
        BTFMember(name="nsproxy", type_id=2, bit_offset=_TASK_NSPROXY_OFF * 8),
    ]
    nsproxy_members = [
        BTFMember(name="count", type_id=1, bit_offset=0),
        BTFMember(name="net_ns", type_id=3, bit_offset=_NSPROXY_NET_NS_OFF * 8),
    ]
    ts = _make_btf_type(
        id=1,
        name="task_struct",
        kind=BTFKind.STRUCT,
        members=task_members,
    )
    ns = _make_btf_type(
        id=2,
        name="nsproxy",
        kind=BTFKind.STRUCT,
        members=nsproxy_members,
    )
    return _build_btf_table([ts, ns])


class TestFollowNsproxyToInitNet:
    """Tests for _follow_nsproxy_to_init_net."""

    def test_follows_full_chain_x86_64(self) -> None:
        """nsproxy pointer chain: init_task.nsproxy->nsproxy.net_ns."""
        arch = X86_64Arch()
        delta = 0xFFFF_8880_0000_0000
        init_task_phys = 0x200_0000

        nsproxy_va = 0xFFFF_8880_0300_0000
        nsproxy_phys = nsproxy_va - delta
        init_net_va = 0xFFFF_8880_0400_0000

        # Build a dump with the pointer chain
        size = max(init_task_phys, nsproxy_phys) + 8192
        buf = bytearray(b"\x00" * size)
        # init_task.nsproxy = nsproxy_va
        struct.pack_into("<Q", buf, init_task_phys + _TASK_NSPROXY_OFF, nsproxy_va)
        # nsproxy.net_ns = init_net_va
        struct.pack_into("<Q", buf, nsproxy_phys + _NSPROXY_NET_NS_OFF, init_net_va)

        dump = _StubDump(data=bytes(buf))
        btf = _make_nsproxy_btf_table()

        def _read_ptr(phys: int) -> int | None:
            try:
                raw = struct.unpack("<Q", dump.read(phys, 8))[0]
            except Exception:
                return None
            if raw == 0:
                return None
            masked = arch.mask_pointer(raw)
            return masked if arch.is_kernel_va(masked) else None

        def _va_to_phys(va: int) -> int | None:
            phys = va - delta
            return phys if phys >= 0 else None

        chain = _follow_nsproxy_to_init_net(
            btf,
            init_task_phys,
            btf_member_offset,
            _read_ptr,
            _va_to_phys,
        )
        assert chain.init_net_va == init_net_va
        assert chain.init_net_refusal == "", "a success has nothing to explain"

    def test_keeps_the_intermediate_nsproxy_pointer(self) -> None:
        """The walk names `init_nsproxy` as well as `init_net`.

        The intermediate used to be read and discarded, which cost a symbol
        Volatility types for no saving -- the read had already happened. It is
        also the first step of the cheapest derivation of `init_pid_ns`.
        """
        arch = X86_64Arch()
        init_task_phys = 0x200_0000
        nsproxy_va = 0xFFFF_8880_0300_0000

        buf = bytearray(b"\x00" * (init_task_phys + 8192))
        struct.pack_into("<Q", buf, init_task_phys + _TASK_NSPROXY_OFF, nsproxy_va)
        dump = _StubDump(data=bytes(buf))

        def _read_ptr(phys: int) -> int | None:
            try:
                raw = struct.unpack("<Q", dump.read(phys, 8))[0]
            except Exception:
                return None
            return arch.mask_pointer(raw) if raw else None

        chain = _follow_nsproxy_to_init_net(
            _make_nsproxy_btf_table(),
            init_task_phys,
            btf_member_offset,
            _read_ptr,
            lambda va: None,
        )
        assert chain.nsproxy_va == nsproxy_va
        assert chain.nsproxy_refusal == ""
        # The second step could not be taken, and that is reported separately.
        assert chain.init_net_va is None
        assert "could not be translated" in chain.init_net_refusal
        assert chain.as_source().va == nsproxy_va

    def test_returns_none_when_nsproxy_is_null(self) -> None:
        """Returns None *and says which step failed* when nsproxy is NULL.

        The reason is the point: `net_namespace_list` is walked from
        `init_net`, so this failure used to propagate as an unexplained
        abstention two recoveries downstream. Roadmap R26.
        """
        arch = X86_64Arch()
        init_task_phys = 0x200_0000
        size = init_task_phys + 8192
        buf = bytearray(b"\x00" * size)
        # nsproxy field is zero (NULL)
        dump = _StubDump(data=bytes(buf))
        btf = _make_nsproxy_btf_table()

        def _read_ptr(phys: int) -> int | None:
            try:
                raw = struct.unpack("<Q", dump.read(phys, 8))[0]
            except Exception:
                return None
            if raw == 0:
                return None
            masked = arch.mask_pointer(raw)
            return masked if arch.is_kernel_va(masked) else None

        def _va_to_phys(va: int) -> int | None:
            return va - 0xFFFF_8880_0000_0000

        chain = _follow_nsproxy_to_init_net(
            btf,
            init_task_phys,
            btf_member_offset,
            _read_ptr,
            _va_to_phys,
        )
        assert chain.init_net_va is None
        assert "init_task.nsproxy" in chain.init_net_refusal
        # The first step is what failed, so `init_nsproxy` refuses too, in its
        # own words rather than by borrowing init_net's sentence.
        assert chain.nsproxy_va is None
        assert "did not read as a kernel pointer" in chain.nsproxy_refusal

    def test_returns_none_when_btf_lacks_nsproxy_struct(self) -> None:
        """An absent BTF member names itself rather than reading as a miss."""
        btf = _build_btf_table([])  # empty BTF

        chain = _follow_nsproxy_to_init_net(
            btf,
            0x200_0000,
            btf_member_offset,
            lambda p: None,
            lambda v: None,
        )
        assert chain.init_net_va is None
        assert "task_struct.nsproxy" in chain.init_net_refusal
        assert chain.nsproxy_va is None
        assert "task_struct.nsproxy" in chain.nsproxy_refusal


# ---------------------------------------------------------------------------
# _scan_for_kernel_pgd
# ---------------------------------------------------------------------------


class TestScanForKernelPgd:
    """Tests for _scan_for_kernel_pgd (.data scan for init_mm)."""

    def test_finds_kernel_pgd_near_init_task(self) -> None:
        """Finds swapper_pg_dir via kernel-image pgd in mm_struct."""
        arch = X86_64Arch()
        init_task_phys = 0x200_0000
        pgd_byte_offset = 48  # mm_struct.pgd at offset 48
        mm_count_off = 80
        mm_users_off = 84

        # Place a synthetic init_mm 100 KB after init_task.
        init_mm_phys = init_task_phys + 0x1_9000  # ~100 KB
        # x86_64 kernel-image range is __START_KERNEL_map and above; the
        # direct-map address this used to carry is not where a statically
        # linked swapper_pg_dir can live.
        swapper_pgd_va = 0xFFFF_FFFF_8100_0000  # kernel-image range, page-aligned

        # Build the dump
        size = init_task_phys + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(b"\x00" * size)
        # Write pgd = swapper_pg_dir_va at init_mm_phys + pgd_offset
        struct.pack_into("<Q", buf, init_mm_phys + pgd_byte_offset, swapper_pgd_va)
        # Write mm_count = 1
        struct.pack_into("<i", buf, init_mm_phys + mm_count_off, 1)
        # Write mm_users = 2
        struct.pack_into("<i", buf, init_mm_phys + mm_users_off, 2)

        dump = _StubDump(data=bytes(buf))
        result = _scan_for_kernel_pgd(
            dump,
            arch,
            init_task_phys,
            pgd_byte_offset,
            mm_count_off=mm_count_off,
            mm_users_off=mm_users_off,
        )
        assert result == swapper_pgd_va

    def test_rejects_linear_map_pgd(self) -> None:
        """Rejects mm_struct whose pgd is in the linear map (not kernel-image)."""
        arch = X86_64Arch()
        init_task_phys = 0x200_0000
        pgd_byte_offset = 48

        # A user mm, whose pgd is a slab page below the kernel-image floor.
        user_mm_phys = init_task_phys + 0x1_0000
        user_pgd_va = 0xFFFF_8880_C4A0_1000  # x86_64 direct-map VA

        size = init_task_phys + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(b"\x00" * size)
        struct.pack_into("<Q", buf, user_mm_phys + pgd_byte_offset, user_pgd_va)

        dump = _StubDump(data=bytes(buf))
        result = _scan_for_kernel_pgd(
            dump,
            arch,
            init_task_phys,
            pgd_byte_offset,
        )
        assert result is None

    def test_rejects_non_page_aligned_pgd(self) -> None:
        """Rejects pgd that isn't page-aligned (lower 12 bits not zero)."""
        arch = X86_64Arch()
        init_task_phys = 0x200_0000
        pgd_byte_offset = 48

        mm_phys = init_task_phys + 0x1_0000
        # kernel-image VA but NOT page-aligned (low bits set), so alignment
        # is the only reason this must be rejected.
        bad_pgd_va = 0xFFFF_FFFF_8100_0123

        size = init_task_phys + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(b"\x00" * size)
        struct.pack_into("<Q", buf, mm_phys + pgd_byte_offset, bad_pgd_va)

        dump = _StubDump(data=bytes(buf))
        result = _scan_for_kernel_pgd(
            dump,
            arch,
            init_task_phys,
            pgd_byte_offset,
        )
        assert result is None

    def test_rejects_invalid_mm_count(self) -> None:
        """Rejects candidate when mm_count is out of range."""
        arch = X86_64Arch()
        init_task_phys = 0x200_0000
        pgd_byte_offset = 48
        mm_count_off = 80

        mm_phys = init_task_phys + 0x1_0000
        swapper_pgd_va = 0xFFFF_8880_0100_0000

        size = init_task_phys + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(b"\x00" * size)
        struct.pack_into("<Q", buf, mm_phys + pgd_byte_offset, swapper_pgd_va)
        # mm_count = 0 (invalid — must be >= 1)
        struct.pack_into("<i", buf, mm_phys + mm_count_off, 0)

        dump = _StubDump(data=bytes(buf))
        result = _scan_for_kernel_pgd(
            dump,
            arch,
            init_task_phys,
            pgd_byte_offset,
            mm_count_off=mm_count_off,
        )
        assert result is None

    def test_picks_closest_candidate(self) -> None:
        """When multiple candidates exist, picks the one closest to init_task."""
        arch = X86_64Arch()
        init_task_phys = 0x200_0000
        pgd_byte_offset = 48

        # Two valid candidates — one close, one far
        close_phys = init_task_phys + 0x1_0000  # 64 KB away
        far_phys = init_task_phys + 0x30_0000  # 3 MB away
        close_pgd_va = 0xFFFF_FFFF_8100_0000
        far_pgd_va = 0xFFFF_FFFF_8200_0000

        size = init_task_phys + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(b"\x00" * size)
        struct.pack_into("<Q", buf, close_phys + pgd_byte_offset, close_pgd_va)
        struct.pack_into("<Q", buf, far_phys + pgd_byte_offset, far_pgd_va)

        dump = _StubDump(data=bytes(buf))
        result = _scan_for_kernel_pgd(
            dump,
            arch,
            init_task_phys,
            pgd_byte_offset,
        )
        assert result == close_pgd_va

    def test_returns_none_for_empty_dump(self) -> None:
        """Returns None when the dump has insufficient data."""
        arch = X86_64Arch()
        dump = _StubDump(data=b"\x00" * 16)
        result = _scan_for_kernel_pgd(
            dump,
            arch,
            init_task_phys=0x200_0000,
            pgd_byte_offset=48,
        )
        assert result is None


# ---------------------------------------------------------------------------
# _scan_for_modules_list
# ---------------------------------------------------------------------------


def _never_in_image(va: int) -> bool:
    """Report every VA in this section's layouts as outside the image.

    The layouts in ``TestScanForModulesList`` put the sentinel and the module
    structs alike behind a single direct-map delta, so "not in the image" is
    what a real translator would say about them. Those tests exercise the
    ``list_head`` checks; the image-residency rule they would otherwise trip
    over gets its own layout in ``TestModulesScanWeighsRingsNotDistance``.
    """
    return False


class TestScanForModulesList:
    """Tests for _scan_for_modules_list (.data scan for modules sentinel)."""

    def test_finds_valid_modules_list_head(self) -> None:
        """Finds modules list_head with valid doubly-linked module entry."""
        arch = X86_64Arch()
        delta = 0xFFFF_8880_0000_0000
        init_task_phys = 0x200_0000

        mod_list_off = 16  # module.list byte offset within struct module
        mod_name_off = 48  # module.name byte offset (must not overlap list_head)

        # Place sentinel 200 KB after init_task
        sentinel_phys = init_task_phys + 0x3_2000
        sentinel_va = sentinel_phys + delta

        # Place module struct 500 KB after init_task (in .data / kernel image)
        mod_base_phys = init_task_phys + 0x8_0000
        # module.list is at mod_base_phys + mod_list_off
        mod_list_phys = mod_base_phys + mod_list_off
        mod_list_va = mod_list_phys + delta

        size = init_task_phys + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(b"\x00" * size)

        # Sentinel: next = mod_list_va, prev = mod_list_va (single-module list)
        struct.pack_into("<Q", buf, sentinel_phys, mod_list_va)  # next
        struct.pack_into("<Q", buf, sentinel_phys + 8, mod_list_va)  # prev

        # Module's list_head: next = sentinel_va, prev = sentinel_va
        struct.pack_into("<Q", buf, mod_list_phys, sentinel_va)  # next
        struct.pack_into("<Q", buf, mod_list_phys + 8, sentinel_va)  # prev

        # Module name: "nf_tables\x00"
        name = b"nf_tables\x00"
        buf[mod_base_phys + mod_name_off : mod_base_phys + mod_name_off + len(name)] = name

        dump = _StubDump(data=bytes(buf))

        def va_to_phys(va: int) -> int | None:
            phys = va - delta
            return phys if phys >= 0 else None

        result = _scan_for_modules_list(
            dump,
            arch,
            init_task_phys,
            mod_list_off,
            mod_name_off,
            va_to_phys=va_to_phys,
            va_pa_delta=delta,
            in_image=_never_in_image,
        )
        assert result == sentinel_va

    def test_rejects_empty_list(self) -> None:
        """Rejects list_head where next == prev == self (no modules)."""
        arch = X86_64Arch()
        delta = 0xFFFF_8880_0000_0000
        init_task_phys = 0x200_0000

        sentinel_phys = init_task_phys + 0x1_0000
        sentinel_va = sentinel_phys + delta

        size = init_task_phys + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(b"\x00" * size)
        # Self-referential = empty list
        struct.pack_into("<Q", buf, sentinel_phys, sentinel_va)
        struct.pack_into("<Q", buf, sentinel_phys + 8, sentinel_va)

        dump = _StubDump(data=bytes(buf))

        def va_to_phys(va: int) -> int | None:
            phys = va - delta
            return phys if phys >= 0 else None

        result = _scan_for_modules_list(
            dump,
            arch,
            init_task_phys,
            mod_list_off=16,
            mod_name_off=24,
            va_to_phys=va_to_phys,
            va_pa_delta=delta,
            in_image=_never_in_image,
        )
        assert result is None

    def test_rejects_non_printable_module_name(self) -> None:
        """Rejects candidate when module name contains non-printable bytes."""
        arch = X86_64Arch()
        delta = 0xFFFF_8880_0000_0000
        init_task_phys = 0x200_0000

        mod_list_off = 16
        mod_name_off = 48

        sentinel_phys = init_task_phys + 0x3_2000
        sentinel_va = sentinel_phys + delta

        mod_base_phys = init_task_phys + 0x8_0000
        mod_list_phys = mod_base_phys + mod_list_off
        mod_list_va = mod_list_phys + delta

        size = init_task_phys + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(b"\x00" * size)

        # Set up valid list_head pointers
        struct.pack_into("<Q", buf, sentinel_phys, mod_list_va)
        struct.pack_into("<Q", buf, sentinel_phys + 8, mod_list_va)
        struct.pack_into("<Q", buf, mod_list_phys, sentinel_va)
        struct.pack_into("<Q", buf, mod_list_phys + 8, sentinel_va)

        # Non-printable module name
        bad_name = b"\x01\x02\x03\x00"
        buf[mod_base_phys + mod_name_off : mod_base_phys + mod_name_off + len(bad_name)] = bad_name

        dump = _StubDump(data=bytes(buf))

        def va_to_phys(va: int) -> int | None:
            phys = va - delta
            return phys if phys >= 0 else None

        result = _scan_for_modules_list(
            dump,
            arch,
            init_task_phys,
            mod_list_off,
            mod_name_off,
            va_to_phys=va_to_phys,
            va_pa_delta=delta,
            in_image=_never_in_image,
        )
        assert result is None

    def test_rejects_broken_back_pointer(self) -> None:
        """Rejects candidate when module.list.prev doesn't point back."""
        arch = X86_64Arch()
        delta = 0xFFFF_8880_0000_0000
        init_task_phys = 0x200_0000

        mod_list_off = 16
        mod_name_off = 48

        sentinel_phys = init_task_phys + 0x3_2000
        sentinel_va = sentinel_phys + delta

        mod_base_phys = init_task_phys + 0x8_0000
        mod_list_phys = mod_base_phys + mod_list_off
        mod_list_va = mod_list_phys + delta

        size = init_task_phys + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(b"\x00" * size)

        # Sentinel: next -> module
        struct.pack_into("<Q", buf, sentinel_phys, mod_list_va)
        struct.pack_into("<Q", buf, sentinel_phys + 8, mod_list_va)

        # Module's prev does NOT point back to sentinel (broken)
        struct.pack_into("<Q", buf, mod_list_phys, sentinel_va)
        struct.pack_into("<Q", buf, mod_list_phys + 8, 0xFFFF_8880_DEAD_BEEF)

        # Valid name
        name = b"ext4\x00"
        buf[mod_base_phys + mod_name_off : mod_base_phys + mod_name_off + len(name)] = name

        dump = _StubDump(data=bytes(buf))

        def va_to_phys(va: int) -> int | None:
            phys = va - delta
            return phys if phys >= 0 else None

        result = _scan_for_modules_list(
            dump,
            arch,
            init_task_phys,
            mod_list_off,
            mod_name_off,
            va_to_phys=va_to_phys,
            va_pa_delta=delta,
            in_image=_never_in_image,
        )
        assert result is None

    def test_returns_none_for_empty_dump(self) -> None:
        """Returns None when the dump is too small."""
        arch = X86_64Arch()
        dump = _StubDump(data=b"\x00" * 16)

        result = _scan_for_modules_list(
            dump,
            arch,
            init_task_phys=0x200_0000,
            mod_list_off=16,
            mod_name_off=24,
            va_to_phys=lambda va: va - 0xFFFF_8880_0000_0000,
            va_pa_delta=0xFFFF_8880_0000_0000,
            in_image=_never_in_image,
        )
        assert result is None


# ---------------------------------------------------------------------------
# _scan_for_modules_list -- rival rings (R112)
# ---------------------------------------------------------------------------

# A layout with two mapping regimes, because that is what tells a `struct
# module` from a static struct. `.data` -- where the `modules` sentinel lives
# -- sits in the kernel image; a loaded module's own `struct module` is
# allocated in module space, above the image. The addresses are the shapes
# measured on a real x86_64 dump: a true ring member at 0xffffffffc0936348 and
# the `ftrace_events` decoy's members down at 0xffffffffb6b9ff20, inside the
# image window.
_MODULES_IMAGE_DELTA = 0xFFFF_FFFF_8000_0000
_MODULES_VMALLOC_VA_BASE = 0xFFFF_FFFF_C000_0000
_MODULES_VMALLOC_PHYS_BASE = 0x30_0000

_MODULES_LIST_OFF = 16  # struct module.list byte offset
_MODULES_NAME_OFF = 48  # struct module.name byte offset (past the list_head)

_MODULES_INIT_TASK_PHYS = 0x200_0000
_MODULES_DUMP_SIZE = 0x260_0000  # covers init_task's +/- 4 MB scan window

# Three module-space `struct module.list` addresses, far enough apart that the
# structs they belong to do not overlap.
_MOD_NF_TABLES_VA = 0xFFFF_FFFF_C093_6348
_MOD_SND_HDA_VA = 0xFFFF_FFFF_C0A2_0100
_MOD_XFS_VA = 0xFFFF_FFFF_C0B1_4200


def _modules_va_to_phys(va: int) -> int | None:
    """Translate both regimes of the rival-ring layout."""
    if va >= _MODULES_VMALLOC_VA_BASE:
        return va - _MODULES_VMALLOC_VA_BASE + _MODULES_VMALLOC_PHYS_BASE
    phys = va - _MODULES_IMAGE_DELTA
    return phys if phys >= 0 else None


def _modules_in_image(va: int) -> bool:
    """Place a VA of the rival-ring layout, as `VirtualTranslator` would.

    The premise these tests rest on is stated here rather than borrowed from an
    architecture window, so the cases cannot be invalidated by a change to how
    a real kernel image range is modelled: anything below module space is
    statically linked and therefore image-resident, anything above it is a
    runtime allocation and therefore not.
    """
    return va < _MODULES_VMALLOC_VA_BASE


def _image_va(phys: int) -> int:
    """The kernel-image VA that the rival-ring layout maps *phys* to."""
    return phys + _MODULES_IMAGE_DELTA


def _write_module_ring(
    buf: bytearray,
    *,
    sentinel_phys: int,
    members: list[tuple[int, bytes]],
) -> int:
    """Close a doubly-linked ring from *sentinel_phys* through *members*.

    Each member is a ``(list_va, name)`` pair naming the VA of a
    ``struct module.list``; it is written at whatever physical address the same
    translator the scan is given resolves that VA to, so a caller states only
    the regime it wants. Returns the sentinel's runtime VA.
    """
    sentinel_va = _image_va(sentinel_phys)
    prev_va, prev_phys = sentinel_va, sentinel_phys
    for list_va, name in members:
        list_phys = _modules_va_to_phys(list_va)
        if list_phys is None:
            raise ValueError(f"untranslatable test address {list_va:#x}")
        struct.pack_into("<Q", buf, prev_phys, list_va)  # predecessor.next
        struct.pack_into("<Q", buf, list_phys + 8, prev_va)  # this.prev
        name_at = list_phys - _MODULES_LIST_OFF + _MODULES_NAME_OFF
        buf[name_at : name_at + len(name) + 1] = name + b"\x00"
        prev_va, prev_phys = list_va, list_phys
    struct.pack_into("<Q", buf, prev_phys, sentinel_va)  # last.next
    struct.pack_into("<Q", buf, sentinel_phys + 8, prev_va)  # sentinel.prev
    return sentinel_va


def _run_modules_scan(
    buf: bytearray,
    *,
    refusal_sink: list[str] | None = None,
) -> int | None:
    """Run `_scan_for_modules_list` over the rival-ring layout in *buf*."""
    return _scan_for_modules_list(
        _StubDump(data=bytes(buf)),
        X86_64Arch(),
        _MODULES_INIT_TASK_PHYS,
        _MODULES_LIST_OFF,
        _MODULES_NAME_OFF,
        va_to_phys=_modules_va_to_phys,
        va_pa_delta=_MODULES_IMAGE_DELTA,
        in_image=_modules_in_image,
        refusal_sink=refusal_sink,
    )


class TestModulesScanWeighsRingsNotDistance:
    """The `modules` sentinel is chosen by what its ring contains.

    A `struct module` is allocated when the module is loaded, so it cannot lie
    inside the statically linked kernel image. A ring whose members do lie
    there is therefore a chain of static structs -- the `ftrace_events` decoy
    class, which put 1293 trace events in Volatility's `lsmod` -- no matter how
    consistent its pointers are. Proximity to `init_task` carries no such
    argument, and two rings that both survive the content test are a question
    the scan cannot answer, so it declines rather than guesses. This is the
    same invariant `recover_net_namespace_list` applies to `net_namespace_list`.
    """

    def _decoy_ring(self, buf: bytearray) -> int:
        """A closed, plausibly named ring 4 KB from init_task, in the image."""
        return _write_module_ring(
            buf,
            sentinel_phys=_MODULES_INIT_TASK_PHYS + 0x1000,
            members=[
                (_image_va(_MODULES_INIT_TASK_PHYS + 0x2000), b"initcall_finish"),
                (_image_va(_MODULES_INIT_TASK_PHYS + 0x3000), b"sys_enter"),
            ],
        )

    def _genuine_ring(self, buf: bytearray) -> int:
        """A closed ring 1 MB from init_task whose members are in module space."""
        return _write_module_ring(
            buf,
            sentinel_phys=_MODULES_INIT_TASK_PHYS + 0x10_0000,
            members=[
                (_MOD_NF_TABLES_VA, b"nf_tables"),
                (_MOD_SND_HDA_VA, b"snd_hda_intel"),
            ],
        )

    def _rival_genuine_ring(self, buf: bytearray) -> int:
        """A second module-space ring, 2 MB from init_task."""
        return _write_module_ring(
            buf,
            sentinel_phys=_MODULES_INIT_TASK_PHYS + 0x20_0000,
            members=[(_MOD_XFS_VA, b"xfs")],
        )

    def test_a_nearer_image_resident_ring_does_not_beat_a_farther_real_one(
        self,
    ) -> None:
        """The decoy wins on distance and loses on content, so content decides.

        This is the shape the scan actually met: a static ring sits closer to
        `init_task` than the real sentinel does. While candidates were pruned
        by distance *before* their rings were walked, the farther ring was
        invisible by construction and the decoy was published.
        """
        buf = bytearray(_MODULES_DUMP_SIZE)
        decoy_va = self._decoy_ring(buf)
        genuine_va = self._genuine_ring(buf)
        assert decoy_va < genuine_va  # the decoy really is the nearer one

        sink: list[str] = []

        assert _run_modules_scan(buf, refusal_sink=sink) == genuine_va
        assert sink == []

    def test_an_image_resident_member_rejects_the_ring(self) -> None:
        """The decoy alone is refused, not merely outranked.

        Its pointers close, its names are identifier-like, and its back pointer
        agrees -- every check the scan had before this one. Only where its
        members live separates it from the real list.
        """
        buf = bytearray(_MODULES_DUMP_SIZE)
        self._decoy_ring(buf)
        assert _modules_in_image(
            _image_va(_MODULES_INIT_TASK_PHYS + 0x2000),
        )

        sink: list[str] = []

        assert _run_modules_scan(buf, refusal_sink=sink) is None
        assert sink == []  # no candidate survived, so nothing was ambiguous

    def test_two_surviving_rings_abstain_and_say_why(self) -> None:
        """Ambiguity is reported, because either answer would be a guess.

        Publishing one of two equally supported sentinels would make Volatility
        walk a list it cannot check, which is worse than a missing symbol.
        """
        buf = bytearray(_MODULES_DUMP_SIZE)
        self._genuine_ring(buf)
        self._rival_genuine_ring(buf)

        sink: list[str] = []

        assert _run_modules_scan(buf, refusal_sink=sink) is None
        assert sink == [MODULES_AMBIGUOUS_WARNING.format(2)]

    def test_a_lone_surviving_ring_is_still_published(self) -> None:
        """The abstention is about rivals, not about being strict."""
        buf = bytearray(_MODULES_DUMP_SIZE)
        genuine_va = self._genuine_ring(buf)

        sink: list[str] = []

        assert _run_modules_scan(buf, refusal_sink=sink) == genuine_va
        assert sink == []

    def test_an_image_resident_sentinel_is_not_itself_disqualifying(
        self,
    ) -> None:
        """`modules` is a static `list_head`, so the sentinel is image-resident.

        The rule applies to ring members only. Applying it to the sentinel too
        would reject every real module list on every kernel.
        """
        buf = bytearray(_MODULES_DUMP_SIZE)
        genuine_va = self._genuine_ring(buf)

        assert _modules_in_image(genuine_va)
        assert _run_modules_scan(buf) == genuine_va

    def test_the_scan_runs_without_a_refusal_sink(self) -> None:
        """`refusal_sink` is optional, so an ambiguous dump must not crash."""
        buf = bytearray(_MODULES_DUMP_SIZE)
        self._genuine_ring(buf)
        self._rival_genuine_ring(buf)

        assert _run_modules_scan(buf) is None


class TestAliasDoesNotSuppressThisRecovery:
    """An alias is not a recovery, and `needed` must keep saying so.

    On x86_64 `swapper_pg_dir` arrives in `symbols` from
    `ArchDefinition.required_symbol_aliases`, which restates `init_top_pgt`'s
    value under a second name. Counting that as "already have" would drop the
    symbol out of `needed` and suppress the only *independent* derivation of
    it -- the `init_task.active_mm -> init_mm.pgd` walk this module performs --
    and with it the cross-check `find_base_disagreements` runs over the two.

    These call `_symbols_needing_recovery`, the named helper `_execute` itself
    calls. An earlier `inspect.getsource` test existed only to pin the inlined
    set expression to the one production ran; naming the predicate makes that
    unnecessary, so it was deleted rather than kept alongside.
    """

    def test_needed_still_contains_swapper_pg_dir_after_the_alias_fires(
        self,
    ) -> None:
        symbols = {
            "_stext": 0xFFFF_FFFF_8100_0000,
            "init_top_pgt": 0xFFFF_FFFF_8202_2000,
        }
        aliased = _apply_symbol_aliases(symbols, X86_64Arch())

        needed = _symbols_needing_recovery(symbols, aliased)

        assert symbols["swapper_pg_dir"] == 0xFFFF_FFFF_8202_2000
        assert "swapper_pg_dir" in needed

    def test_a_genuinely_recovered_swapper_pg_dir_drops_out_of_needed(
        self,
    ) -> None:
        """The complement: only an *alias* is exempted, not the symbol.

        Without this, an implementation that simply never subtracts
        `swapper_pg_dir` would pass the test above while re-running a recovery
        the dump had no need of.
        """
        symbols = {
            "_stext": 0xFFFF_FFFF_8100_0000,
            "swapper_pg_dir": 0xFFFF_FFFF_8202_2000,
        }
        aliased = _apply_symbol_aliases(symbols, X86_64Arch())

        needed = _symbols_needing_recovery(symbols, aliased)

        assert aliased == {}
        assert "swapper_pg_dir" not in needed

    def test_an_aliased_name_is_excluded_from_the_pre_merge_stamp(self) -> None:
        """`KALLSYMS_PRE_MERGE_KEY` records what kallsyms already had.

        The stamp is `SYNTHESIZABLE_SYMBOLS - needed`, which with the new
        `needed` is `S & (K - A)` -- aliased names excluded by construction.
        Recording one there would invert the provenance the stamp exists to
        make legible, since an alias is precisely what kallsyms did not have.
        """
        symbols = {
            "_stext": 0xFFFF_FFFF_8100_0000,
            "init_top_pgt": 0xFFFF_FFFF_8202_2000,
            "init_files": 0xFFFF_FFFF_8300_0000,
        }
        aliased = _apply_symbol_aliases(symbols, X86_64Arch())

        needed = _symbols_needing_recovery(symbols, aliased)
        pre_merge = SYNTHESIZABLE_SYMBOLS - needed

        assert pre_merge == {"init_files"}


class TestTheGateExcusesWhatAnArchitectureCannotHave:
    """A name no ARM64 kernel links must not hold the recovery gate open.

    `idt_table` is the case that forced this: an ARM64 kernel has no IDT, so
    the name is absent from every ARM64 symbol table by construction. Left in
    the set, it makes `_symbols_absent_entirely` permanently non-empty there --
    the demand gate can never close, every ARM64 dump pays the full
    ``swapper/0`` sweep and the pointer-following synthesis however complete
    its kallsyms is, and `data_symbols.py` reports the symbol as withheld on
    every run. That is the same architecture-blind-predicate defect R34 fixed
    for `unsatisfied_required_symbols`, and it is fixed here the same way,
    from the same `ArchDefinition` data.
    """

    @staticmethod
    def _complete_arm64_table() -> dict[str, int]:
        """Every synthesizable name an ARM64 kernel can actually carry."""
        return {
            name: 0xFFFF_8000_8100_0000 + index * 0x1000
            for index, name in enumerate(sorted(_synthesizable_here(AArch64Arch())))
        }

    def test_a_complete_arm64_table_closes_the_demand_gate(self) -> None:
        absent = _symbols_absent_entirely(
            self._complete_arm64_table(),
            arch=AArch64Arch(),
        )
        assert absent == frozenset()

    def test_without_the_architecture_it_stays_open_forever(self) -> None:
        """The counterfactual, so the excusal cannot be silently dropped.

        Also documents the safe default: an unresolved architecture excuses
        nothing, which over-reports demand rather than skipping a recovery.
        """
        assert _symbols_absent_entirely(self._complete_arm64_table()) == frozenset(
            {"idt_table"},
        )

    def test_the_reporting_gate_excuses_it_too(self) -> None:
        """Otherwise every ARM64 run warns about a symbol ARM64 cannot have."""
        symbols = self._complete_arm64_table()
        needed = _symbols_needing_recovery(symbols, {}, arch=AArch64Arch())
        assert "idt_table" not in needed

    def test_x86_64_excuses_nothing_here(self) -> None:
        """The exclusion is measured per architecture, not a general escape.

        `X86_64Arch` declares no inapplicable required symbols, so the gate on
        the primary architecture is exactly what it was before this change.
        """
        assert _synthesizable_here(X86_64Arch()) == SYNTHESIZABLE_SYMBOLS


class TestNoSymbolTableIsAnAbstentionNotAMiss:
    """`symbols=None` must produce a refusal that names the missing input.

    The table fingerprints are the one recovery here that needs kallsyms' own
    table -- it supplies the ``_etext`` search bound and the address every
    signature member has to contain -- so without one they are not attempted at
    all. `FINGERPRINTS_NO_SYMBOLS_WARNING` says exactly that, and it was
    unreachable in practice: `Pipeline._execute` passed its `symbols` dict
    unconditionally, and a dict is never None, so a `CONFIG_KALLSYMS=n` kernel
    was told its fingerprints had missed rather than that they could not run.
    This is the behaviour the pipeline-side fix makes reachable; it is pinned
    here so the two halves cannot drift apart silently.
    """

    @staticmethod
    def _refusals() -> dict[str, str]:
        """Run the synthesis with no symbol table and return every refusal."""
        refusals: dict[str, str] = {}
        synthesize_data_symbols(
            _StubDump(data=b"\x00" * 0x200_0000),
            X86_64Arch(),
            InitTaskResult(
                va=0xFFFF_FFFF_0000_0000,
                phys=0x100_0000,
                va_to_pa_delta=0xFFFF_8880_0000_0000,
            ),
            0,
            _build_btf_table([]),
            refusal_sink=refusals,
            symbols=None,
        )
        return refusals

    def test_every_fingerprinted_symbol_says_why_it_was_not_attempted(self) -> None:
        refusals = TestNoSymbolTableIsAnAbstentionNotAMiss._refusals()
        fingerprinted = {signature.symbol for signature in TABLE_SIGNATURES}
        assert fingerprinted
        for name in fingerprinted:
            assert FINGERPRINTS_NO_SYMBOLS_WARNING in refusals[name]

    def test_the_refusal_reaches_the_operator_channel_too(self) -> None:
        """A symbol the caller asked for must reach `warning_sink`, not only the
        diagnostic sink -- otherwise the reason is recorded where no operator
        looks."""
        warnings: list[str] = []
        wanted = sorted({signature.symbol for signature in TABLE_SIGNATURES})
        synthesize_data_symbols(
            _StubDump(data=b"\x00" * 0x200_0000),
            X86_64Arch(),
            InitTaskResult(
                va=0xFFFF_FFFF_0000_0000,
                phys=0x100_0000,
                va_to_pa_delta=0xFFFF_8880_0000_0000,
            ),
            0,
            _build_btf_table([]),
            warning_sink=warnings,
            needed=wanted,
            symbols=None,
        )
        assert [w for w in warnings if FINGERPRINTS_NO_SYMBOLS_WARNING in w]
