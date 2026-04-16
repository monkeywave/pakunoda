"""A6 regression tests for Pipeline._validate_init_task_at.

The previous implementation used a hardcoded ``pid_deltas`` tuple that
"happened to work" on a handful of kernel versions. These tests build
synthetic task_struct prefixes for kernels 3.10, 4.19, 5.4, 5.15, and
6.8 (covering the layout drift across the kernel lifespan) and assert
the new window-scan-with-list_head-validation finds PID=0 in each.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.pipeline import Pipeline


# Kernel canonical pointers we use as plausible tasks.next/prev values.
_KVA_X86 = 0xFFFF_8800_0000_1000
_KVA_X86_2 = 0xFFFF_8800_0000_2000
_KVA_ARM64 = 0xFFFF_0001_2345_6000
_KVA_ARM64_TAGGED = 0x3FFF_0001_2345_7000  # KASAN_SW_TAGS top-byte tag


@dataclass
class _StubDump:
    """In-memory MemoryDump stub: only ``read`` is exercised by A6."""

    data: bytes

    def __len__(self) -> int:
        return len(self.data)

    def read(self, phys_offset: int, size: int) -> bytes:
        return self.data[phys_offset : phys_offset + size]


def _build_task_struct_window(
    *,
    pid_offset: int,
    tasks_offset: int,
    comm_offset: int,
    tasks_next: int,
    tasks_prev: int,
    pad: int = 1024,
) -> tuple[bytes, int]:
    """Build a synthetic memory image with a task_struct + leading padding.

    Returns ``(data, comm_phys)`` — the absolute address of the comm field
    in the synthetic dump.
    """
    if not (pid_offset < tasks_offset < comm_offset):
        raise ValueError("offsets must be ordered: pid < tasks < comm")

    struct_size = comm_offset + 16
    buf = bytearray(b"\xCC" * (pad + struct_size + pad))
    base = pad
    # Pid = 0
    struct.pack_into("<I", buf, base + pid_offset, 0)
    # Tasks list_head = (next, prev) both kernel pointers
    struct.pack_into("<QQ", buf, base + tasks_offset, tasks_next, tasks_prev)
    # Comm = "swapper/0\x00"
    comm_bytes = b"swapper/0\x00\x00\x00\x00\x00\x00\x00"
    buf[base + comm_offset : base + comm_offset + 16] = comm_bytes
    return bytes(buf), base + comm_offset


# Layouts roughly mirror real task_struct field offsets across kernel
# versions. tasks_offset must be 8-byte aligned (list_head holds two
# pointers); pid_offset must be 4-byte aligned (u32). Real layouts
# satisfy both — these stay realistic.
_LAYOUTS = {
    # kernel ~3.10 — small task_struct, pid near offset 200
    "3.10": (200, 600, 856),
    # kernel ~4.19 — pid offset grew slightly
    "4.19": (304, 696, 1056),
    # kernel ~5.4 — modern range
    "5.4": (1192, 1496, 1904),
    # kernel ~5.15 — same family
    "5.15": (1192, 1520, 1928),
    # kernel ~6.8 — wider
    "6.8": (1320, 1800, 2208),
}


class TestValidateInitTaskAtAcrossKernels:
    """A6: no hardcoded pid_deltas — works on every layout in _LAYOUTS."""

    def test_all_kernel_versions_x86_64(self) -> None:
        pipeline = Pipeline()
        arch = X86_64Arch()
        for label, (pid_off, tasks_off, comm_off) in _LAYOUTS.items():
            data, comm_phys = _build_task_struct_window(
                pid_offset=pid_off,
                tasks_offset=tasks_off,
                comm_offset=comm_off,
                tasks_next=_KVA_X86,
                tasks_prev=_KVA_X86_2,
            )
            dump = _StubDump(data)
            pid_phys = pipeline._validate_init_task_at(
                dump, comm_phys, arch  # type: ignore[arg-type]
            )
            assert pid_phys is not None, f"failed on layout {label}"
            # The returned address must be the PID field — i.e., comm - pid_delta.
            expected_delta = comm_off - pid_off
            assert pid_phys == comm_phys - expected_delta, (
                f"layout {label}: returned wrong pid_phys"
            )

    def test_arm64_canonical_pointers(self) -> None:
        pipeline = Pipeline()
        arch = AArch64Arch()
        pid_off, tasks_off, comm_off = _LAYOUTS["6.8"]
        data, comm_phys = _build_task_struct_window(
            pid_offset=pid_off,
            tasks_offset=tasks_off,
            comm_offset=comm_off,
            tasks_next=_KVA_ARM64,
            tasks_prev=_KVA_ARM64 + 0x1000,
        )
        pid_phys = pipeline._validate_init_task_at(
            _StubDump(data), comm_phys, arch  # type: ignore[arg-type]
        )
        assert pid_phys == comm_phys - (comm_off - pid_off)

    def test_arm64_kasan_tagged_pointers(self) -> None:
        """A7 + A6: tagged tasks pointers must validate via arch.is_kernel_va."""
        pipeline = Pipeline()
        arch = AArch64Arch()
        pid_off, tasks_off, comm_off = _LAYOUTS["6.8"]
        data, comm_phys = _build_task_struct_window(
            pid_offset=pid_off,
            tasks_offset=tasks_off,
            comm_offset=comm_off,
            tasks_next=_KVA_ARM64_TAGGED,
            tasks_prev=_KVA_ARM64_TAGGED + 0x1000,
        )
        pid_phys = pipeline._validate_init_task_at(
            _StubDump(data), comm_phys, arch  # type: ignore[arg-type]
        )
        assert pid_phys is not None, (
            "A7 mask_pointer failed: tagged ARM64 pointers should validate"
        )

    def test_no_pid_zero_in_window_returns_none(self) -> None:
        """Window has no zero u32 → no PID candidate → None."""
        pipeline = Pipeline()
        arch = X86_64Arch()
        # Build a window with all-0xCC bytes (unpacks to large nonzero u32s),
        # then plant comm at a fixed address. PID=0 is absent.
        pad = 1024
        comm_off = 1500
        struct_size = comm_off + 16
        buf = bytearray(b"\xCC" * (pad + struct_size + pad))
        base = pad
        comm_phys = base + comm_off
        buf[comm_phys : comm_phys + 10] = b"swapper/0\x00"
        # Sanity: ensure there's no accidental u32==0 in the window.
        # 0xCC fill guarantees this.
        pid_phys = pipeline._validate_init_task_at(
            _StubDump(bytes(buf)), comm_phys, arch  # type: ignore[arg-type]
        )
        assert pid_phys is None

    def test_pid_zero_without_list_head_rejected(self) -> None:
        """Window has u32==0 but no following list_head pair → reject.

        Prevents false positives from random zero-valued u32s scattered
        in memory (which would have fooled the old hardcoded delta loop).
        """
        pipeline = Pipeline()
        arch = X86_64Arch()
        pad = 1024
        comm_off = 1500
        struct_size = comm_off + 16
        buf = bytearray(b"\xCC" * (pad + struct_size + pad))
        base = pad
        # PID=0 candidates everywhere, but no kernel-VA pointers anywhere
        for off in range(0, comm_off - 16, 4):
            struct.pack_into("<I", buf, base + off, 0)
        comm_phys = base + comm_off
        buf[comm_phys : comm_phys + 10] = b"swapper/0\x00"
        pid_phys = pipeline._validate_init_task_at(
            _StubDump(bytes(buf)), comm_phys, arch  # type: ignore[arg-type]
        )
        assert pid_phys is None, (
            "Random PID=0 without list_head must NOT validate as init_task"
        )

    def test_window_too_small_returns_none(self) -> None:
        """comm_phys < 56 bytes from start → not enough room → None."""
        pipeline = Pipeline()
        arch = X86_64Arch()
        data = b"\x00" * 60 + b"swapper/0\x00\x00\x00\x00\x00\x00\x00"
        dump = _StubDump(data)
        # comm_phys = 60, window_size = min(2400, 60) = 60 — too tight
        # for the >=56 minimum, but exact boundary; explicitly test 30
        pid_phys = pipeline._validate_init_task_at(
            dump, 30, arch  # type: ignore[arg-type]
        )
        assert pid_phys is None

    def test_arch_none_uses_default_x86_64_kernel_va(self) -> None:
        """A6 fallback: arch=None must still work for x86_64 dumps."""
        pipeline = Pipeline()
        pid_off, tasks_off, comm_off = _LAYOUTS["5.15"]
        data, comm_phys = _build_task_struct_window(
            pid_offset=pid_off,
            tasks_offset=tasks_off,
            comm_offset=comm_off,
            tasks_next=_KVA_X86,
            tasks_prev=_KVA_X86_2,
        )
        pid_phys = pipeline._validate_init_task_at(
            _StubDump(data), comm_phys, None  # type: ignore[arg-type]
        )
        assert pid_phys == comm_phys - (comm_off - pid_off)


class TestDisambiguateInitTaskCandidates:
    """A12: container-host init_task disambiguation.

    When multiple ``swapper/0`` windows validate, pick the bootstrap host
    kernel's init_task deterministically:

    1. empty list → None
    2. single candidate → that candidate (no change)
    3. kallsyms has init_task → candidate whose low 12 bits (page offset)
       match the kallsyms VA
    4. no kallsyms → lowest VA wins and result is flagged container_host
    """

    def _make_result(self) -> object:
        """Build a minimal PipelineResult-like object exercised by the helper."""
        from pakunoda.pipeline import PipelineResult

        return PipelineResult(success=False)

    def test_empty_candidates_returns_none(self) -> None:
        pipeline = Pipeline()
        assert (
            pipeline._disambiguate_init_task_candidates([], None, None, None) is None
        )

    def test_single_candidate_short_circuits(self) -> None:
        pipeline = Pipeline()
        result = self._make_result()
        chosen = pipeline._disambiguate_init_task_candidates(
            [0x1_0000_0000], None, None, result,  # type: ignore[arg-type]
        )
        assert chosen == 0x1_0000_0000
        # Single-candidate path must NOT flag container_host.
        assert "container_host" not in result.metadata  # type: ignore[attr-defined]

    def test_kallsyms_match_wins_over_lowest_va(self) -> None:
        """Candidate whose page offset matches kallsyms init_task must win
        even if a different candidate sits lower in memory."""
        pipeline = Pipeline()
        result = self._make_result()
        # Kallsyms says init_task is at 0xffffffff82613940 (low bits 0x940).
        symbols = {"init_task": 0xFFFF_FFFF_8261_3940}
        # Two candidates: 0x82000000 sits lower but low bits don't match.
        # 0x82700940 sits higher but page offset matches.
        candidates = [0x8200_0000, 0x8270_0940]
        chosen = pipeline._disambiguate_init_task_candidates(
            candidates, symbols, None, result,  # type: ignore[arg-type]
        )
        assert chosen == 0x8270_0940
        # kallsyms-matching branch must NOT set container_host.
        assert "container_host" not in result.metadata  # type: ignore[attr-defined]

    def test_lowest_va_wins_without_kallsyms(self) -> None:
        pipeline = Pipeline()
        result = self._make_result()
        candidates = [0x8270_0000, 0x8200_0000, 0x82FF_0000]
        chosen = pipeline._disambiguate_init_task_candidates(
            candidates, None, None, result,  # type: ignore[arg-type]
        )
        assert chosen == 0x8200_0000
        assert result.metadata["container_host"] is True  # type: ignore[attr-defined]
        # Warning surfaced so downstream operators can investigate.
        assert any(
            "container_host" in w.lower() or "multiple init_task" in w.lower()
            for w in result.warnings  # type: ignore[attr-defined]
        )

    def test_kallsyms_miss_falls_through_to_lowest_va(self) -> None:
        """Kallsyms present but none of the candidates match → lowest VA
        + container_host flag (same as no-kallsyms path)."""
        pipeline = Pipeline()
        result = self._make_result()
        symbols = {"init_task": 0xFFFF_FFFF_8261_3940}
        # None of these have low bits 0x940.
        candidates = [0x8270_0000, 0x8200_0100, 0x82FF_0000]
        chosen = pipeline._disambiguate_init_task_candidates(
            candidates, symbols, None, result,  # type: ignore[arg-type]
        )
        assert chosen == 0x8200_0100  # lowest
        assert result.metadata["container_host"] is True  # type: ignore[attr-defined]
