"""R251 characterization: pin `init_task` outputs and log lines before splitting.

These tests freeze what the long functions in `pakunoda.init_task` return and
log on the branches the existing suite leaves thin -- the BTF-guided tie, the
heuristic first-bytes scoring, the comm-anchored rejections and the
corroboration-window refusal -- so the R251 extract-function refactor can be
checked as behaviour-preserving rather than merely type-correct.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.errors import OutOfBoundsError
from pakunoda.init_task import (
    InitTaskResult,
    TaskStructLayout,
    _BaseContext,
    _BaseEvidence,
    _implausibility_reason,
    _resolve_init_task_base,
    compute_banner_va,
    disambiguate_init_task_candidates,
    locate_init_task_from_comm,
    runtime_image_va,
)

if TYPE_CHECKING:
    import pytest

_LOGGER = "pakunoda.init_task"
_STEXT = 0xFFFF_FFFF_8100_0000
_DELTA = 0xFFFF_FFFF_8000_0000
_BASE = 0x0100_0000
_READ_START = _BASE - 0x1000


def _records(caplog: pytest.LogCaptureFixture) -> list[tuple[str, str]]:
    return [(r.levelname, r.getMessage()) for r in caplog.records if r.name == _LOGGER]


def _filler(size: int) -> bytearray:
    return bytearray(b"\x41" * size)


def _resolve(
    agreeing: list[tuple[int, int]],
    offsets: dict[int, str],
    data: bytes,
    *,
    task_phys: int,
    comm_phys: int = 0,
    comm_offset: int | None = None,
    symbols: dict[str, int] | None = None,
) -> tuple[int, int] | None:
    arch = X86_64Arch()
    evidence = _BaseEvidence(
        agreeing=agreeing,
        delta=_DELTA,
        task_phys=task_phys,
        read_start=_READ_START,
        data=data,
        btf_field_offsets=offsets,
        comm_phys=comm_phys,
        comm_offset=comm_offset,
    )
    context = _BaseContext(
        arch=arch,
        kaslr_shift=0,
        symbols={"_stext": _STEXT} if symbols is None else symbols,
    )
    return _resolve_init_task_base(evidence, context)


class TestResolveInitTaskBase:
    def test_btf_tie_defers_to_heuristic(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level(logging.DEBUG, logger=_LOGGER)
        pairs = [(_BASE + off, 0) for off in (0x100, 0x200, 0x300)]
        data = _filler(0x3000)
        struct.pack_into("<Q", data, 0x1000 + 0x40, 0)
        struct.pack_into("<Q", data, 0x1000 + 0x80, 0x50)
        struct.pack_into("<Q", data, 0x1000 + 0x80 + 16, _STEXT)
        result = _resolve(
            pairs, {0x100: "ptraced", 0x200: "ptrace_entry"}, bytes(data), task_phys=_BASE + 0x200
        )
        assert result == (0xFFFF_FFFF_8100_0080, _BASE + 0x80)
        assert _records(caplog) == [
            (
                "INFO",
                "BTF-guided: 2 candidates tied at 2 votes; the vote cannot "
                "separate them, deferring to the scoring heuristic",
            ),
            (
                "INFO",
                "init_task VA (heuristic): 0xffffffff81000080 "
                "(base_phys=0x1000080, score=58, 3 self-ref ptrs)",
            ),
        ]

    def test_btf_single_vote_falls_through(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level(logging.DEBUG, logger=_LOGGER)
        data = _filler(0x3000)
        struct.pack_into("<Q", data, 0x1000, 0x7)
        result = _resolve(
            [(_BASE + 0x100, 0)], {0x100: "ptraced"}, bytes(data), task_phys=_BASE + 0x100
        )
        assert result == (0xFFFF_FFFF_8100_0000, _BASE)
        assert _records(caplog) == [
            (
                "DEBUG",
                "BTF-guided: best candidate has only 1 agreement(s), falling through to heuristic",
            ),
            (
                "INFO",
                "init_task VA (heuristic): 0xffffffff81000000 "
                "(base_phys=0x1000000, score=38, 1 self-ref ptrs)",
            ),
        ]

    def test_misaligned_comm_anchor_falls_through(
        self,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        caplog.set_level(logging.DEBUG, logger=_LOGGER)
        pairs = [(_BASE + 0x100, 0), (_BASE + 0x200, 0)]
        result = _resolve(
            pairs,
            {0x100: "ptraced", 0x200: "ptrace_entry"},
            bytes(_filler(0x3000)),
            task_phys=_BASE + 0x80,
            comm_phys=_BASE + 0x501,
            comm_offset=0x500,
        )
        assert result == (0xFFFF_FFFF_8100_0000, _BASE)
        assert _records(caplog) == [
            (
                "DEBUG",
                "comm-anchored init_task base 0x1000001 is not 64-byte "
                "aligned; falling through to the vote",
            ),
            ("INFO", "init_task VA (BTF-guided): 0xffffffff81000000 (2/3 fields agree)"),
        ]

    def test_implausible_comm_anchor_warns(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level(logging.DEBUG, logger=_LOGGER)
        result = _resolve(
            [(_BASE + 0x100, 0)],
            {},
            bytes(_filler(0x3000)),
            task_phys=_BASE,
            comm_phys=0x4000_0500,
            comm_offset=0x500,
        )
        assert result is None
        assert _records(caplog) == [
            (
                "WARNING",
                "Rejecting comm-anchored init_task VA 0xffffffffc0000000: "
                "it follows _stext (0xffffffff81000000) by 1008.0 MiB, beyond "
                "the 128 MiB bound (2.5 times the largest gap in the "
                "ground-truth profiles). This is the signature of "
                "a candidate derived against a different copy of the kernel "
                "image than the running one.",
            ),
        ]

    def test_comm_anchor_accepted(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level(logging.DEBUG, logger=_LOGGER)
        result = _resolve([], {}, b"", task_phys=_BASE, comm_phys=_BASE + 0x500, comm_offset=0x500)
        assert result == (0xFFFF_FFFF_8100_0000, _BASE)
        assert _records(caplog) == [
            (
                "INFO",
                "init_task VA (comm-anchored): 0xffffffff81000000 "
                "(base_phys=0x1000000, comm at +1280)",
            ),
        ]


def test_implausibility_reason_precedes() -> None:
    reason = _implausibility_reason(_STEXT - 0x20_0000, {"_text": _STEXT}, X86_64Arch())
    assert reason == "it precedes _text (0xffffffff81000000) by 2.0 MiB, and .data follows .text"


@dataclass
class _RefusingDump:
    reads: list[tuple[int, int]] = field(default_factory=list)

    def read(self, offset: int, size: int) -> bytes:
        self.reads.append((offset, size))
        raise OutOfBoundsError("boundary")


def test_locate_declines_on_boundary(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger=_LOGGER)
    dump: Any = _RefusingDump()
    layout = TaskStructLayout(comm_offset=0x100, pid_offset=0x10, tasks_offset=0x40)
    assert locate_init_task_from_comm(dump, 0x2000, X86_64Arch(), layout) is None
    assert dump.reads == [(0x1F00, 0x50)]
    assert _records(caplog) == [
        (
            "DEBUG",
            "comm-anchored init_task base 0x1f00 declined: its 80-byte "
            "corroboration window crosses a physical range boundary",
        ),
    ]


@dataclass
class _Result:
    metadata: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


class TestDisambiguate:
    def test_no_anchor_files_warning_once(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level(logging.DEBUG, logger=_LOGGER)
        result = _Result()
        for _ in range(2):
            assert (
                disambiguate_init_task_candidates(
                    [0x3000, 0x1000],
                    None,
                    None,
                    result,
                )
                == 0x1000
            )
        assert result.metadata == {"container_host": True}
        assert result.warnings == [
            "Multiple init_task candidates detected (2); no kallsyms anchor "
            "available; selected lowest-physical candidate 0x1000. Result may be "
            "a containerized guest rather than the bootstrap host kernel."
        ]
        assert [lvl for lvl, _ in _records(caplog)] == ["INFO", "WARNING"] * 2

    def test_ambiguous_anchor(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level(logging.DEBUG, logger=_LOGGER)
        result = _Result()
        selected = disambiguate_init_task_candidates(
            [0x10000, 0x5100, 0x5000],
            None,
            None,
            result,
            anchor_phys=0x5000,
        )
        assert selected == 0x5000
        assert result.metadata == {}
        assert result.warnings == [
            "Multiple init_task candidates detected (3); 2 fell inside the "
            "kallsyms-derived task_struct window at 0x5000, which is ambiguous "
            "rather than corroborating; selected lowest-physical candidate 0x5000."
        ]
        assert _records(caplog) == [
            ("INFO", "init_task disambiguation: 3 init_task candidates validated, disambiguating"),
            (
                "INFO",
                "init_task disambiguation: 2 candidates fell inside the task_struct "
                "window anchored at 0x5000 -- ambiguous, falling through to lowest-physical rule",
            ),
            (
                "WARNING",
                "init_task disambiguation: 2 candidates matched the kallsyms-derived anchor 0x5000 "
                "ambiguously, selecting lowest-physical candidate 0x5000",
            ),
        ]

    def test_anchor_missed(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level(logging.DEBUG, logger=_LOGGER)
        result = _Result()
        selected = disambiguate_init_task_candidates(
            [0x90000, 0x80000],
            None,
            None,
            result,
            anchor_phys=0x5000,
        )
        assert selected == 0x80000
        assert result.warnings == [
            "Multiple init_task candidates detected (2); the kallsyms-derived "
            "task_struct anchor 0x5000 matched none of them; selected "
            "lowest-physical candidate 0x80000."
        ]
        assert _records(caplog)[1:] == [
            (
                "INFO",
                "init_task disambiguation: no candidate fell inside the task_struct "
                "window anchored at 0x5000, falling through to lowest-physical rule",
            ),
            (
                "WARNING",
                "init_task disambiguation: kallsyms-derived anchor 0x5000 matched none of 2 "
                "candidates, selecting lowest-physical candidate 0x80000",
            ),
        ]

    def test_anchor_selects(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level(logging.DEBUG, logger=_LOGGER)
        selected = disambiguate_init_task_candidates(
            [0x1000, 0x5100],
            None,
            None,
            None,
            anchor_phys=0x5000,
        )
        assert selected == 0x5100
        assert _records(caplog)[1] == (
            "INFO",
            "init_task disambiguation: selected candidate 0x5100 inside task_struct "
            "window anchored at 0x5000",
        )


@dataclass(frozen=True)
class _Hit:
    offset: int
    data: bytes
    scanner_name: str = "linux_banner"


def test_compute_banner_va_picks_nearest_image_copy(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger=_LOGGER)
    banner = b"Linux version 6.5.0"
    hits: Any = [
        _Hit(0x0200_0000, banner),
        _Hit(0x0180_0000, banner),
        _Hit(0x0110_0000, b"other"),
        _Hit(0x0120_0000, banner, scanner_name="kallsyms"),
        _Hit(0x10, banner),
    ]
    init = InitTaskResult(va=0, phys=0x0110_0000, va_to_pa_delta=_DELTA)
    va = compute_banner_va(hits, banner, init, X86_64Arch(), 0)
    assert va == 0xFFFF_FFFF_8180_0000
    assert _records(caplog) == [
        (
            "INFO",
            "Synthesized linux_banner VA: 0xffffffff81800000 "
            "(kernel-image copy, 7340032 bytes from init_task)",
        ),
    ]


def test_runtime_image_va_wraps_a_negative_delta_into_a_canonical_va() -> None:
    negative_delta = -0x4000_0000 & ((1 << 64) - 1)  # unsigned spelling of a negative delta
    assert runtime_image_va(X86_64Arch(), 0x0200_0000 + 0xC000_0000, negative_delta) == (
        0x0200_0000 + 0xC000_0000 - 0x4000_0000
    )
    wrapped = runtime_image_va(X86_64Arch(), 0x0100_0000, _DELTA)
    assert wrapped == 0xFFFF_FFFF_8100_0000


def test_runtime_image_va_applies_the_arch_pointer_mask_on_aarch64() -> None:
    arch = AArch64Arch()
    tagged_delta = 0x3FFF_8000_0000_0000  # tag byte instead of the kernel sign extension
    assert runtime_image_va(arch, 0x1234_5000, tagged_delta) == 0xFFFF_8000_1234_5000
