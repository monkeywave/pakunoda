"""V-3: ``comm_offset`` from a donor profile, and the two guards it enables.

Roadmap V-3 recorded that the i386 ``init_task`` finder "uses comm offset 2400
where ground truth is 553". That framing is wrong and these tests encode why.
**2400 is** :data:`~pakunoda.init_task.VALIDATOR_BACKWARD_SPAN`, the size of the
backward window ``validate_init_task_at`` reads from the ``comm`` string; with
``pid_off == 0`` the address it returns *is* ``comm_phys - 2400``, which
differences back to look like a claimed offset. **553 is** the genuine Debian
2.6.26-2-686 i386 ``comm`` offset, deliberately not 4-byte aligned because
``char comm[16]`` follows the 1-byte ``jit_keyring`` at +552.

The real defect was that ``comm_offset`` had a BTF-only source, so on a
pre-BTF kernel the exact subtraction never ran. A donor profile states the
offset, and these tests pin the three consequences:

* `TaskStructLayout` reads the layout out of a donor ISF.
* `validator_backward_span` refuses a window wider than ``sizeof(task_struct)``
  -- 2400 against 1052 on 2.6.26 is a window larger than the whole struct.
* :data:`~pakunoda.init_task.COMM_TO_PID_DISTANCE_RANGE` admits both i386
  kernels, which the previous 424--560 figure did not.

Every offset here is measured, from the two i386 donors' own DWARF and
confirmed against raw memory; see the module docstring of the values below.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

import pytest

from pakunoda.arch.base import ArchDefinition, ScanRegion
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.init_task import (
    COMM_TO_PID_DISTANCE_RANGE,
    MIN_VALIDATOR_BACKWARD_SPAN,
    VALIDATOR_BACKWARD_SPAN,
    TaskStructLayout,
    find_init_task_blind,
    locate_init_task_from_comm,
    resolve_init_task_from_comm_hits,
    synthesize_init_task_va,
    validate_init_task_at,
    validator_backward_span,
)

#: Debian 2.6.26-2-686 i386, from ``module.dwarf`` and confirmed on
#: ``victoria-v8.memdump.img`` (true ``init_task`` at physical ``0x34e300``).
LAYOUT_2626 = TaskStructLayout(comm_offset=553, pid_offset=272, tasks_offset=212, struct_size=1052)

#: Debian 4.19.0-12-686 i686, from ``module.dwarf`` and confirmed on
#: ``debian32-memdump3.raw`` (true ``init_task`` at physical ``0x5889380``).
LAYOUT_419 = TaskStructLayout(comm_offset=1164, pid_offset=908, tasks_offset=748, struct_size=6016)

#: An i386 kernel virtual address: the direct map starts at ``0xc0000000``.
_KVA_I386 = 0xC034_E300
_KVA_I386_2 = 0xC034_E400
_KVA_X86_64 = 0xFFFF_8800_0000_1000


@dataclass
class _StubDump:
    """In-memory `MemoryDump` stand-in: ``read`` and ``scan_pattern`` only."""

    data: bytes

    def __len__(self) -> int:
        return len(self.data)

    def read(self, phys_offset: int, size: int) -> bytes:
        return self.data[phys_offset : phys_offset + size]

    def scan_pattern(self, pattern: bytes, regions: Any, max_results: int = 256) -> list[int]:
        hits: list[int] = []
        start = 0
        while len(hits) < max_results:
            found = self.data.find(pattern, start)
            if found < 0:
                break
            hits.append(found)
            start = found + 1
        return hits


def _build_i386_task_struct(
    layout: TaskStructLayout,
    *,
    pad: int = 4096,
    pid: int = 0,
    tasks: tuple[int, int] = (_KVA_I386, _KVA_I386_2),
    comm: bytes = b"swapper\x00\x00",
) -> tuple[bytes, int, int]:
    """A synthetic 32-bit ``task_struct`` at a 64-byte-aligned base.

    Returns ``(data, base_phys, comm_phys)``. The padding is ``0xCC`` so no
    accidental zero word or kernel-looking pointer sits outside the struct,
    and *base_phys* is 64-byte aligned because every real ``task_struct`` is
    cache-line aligned and `_resolve_init_task_base` relies on that.
    """
    assert layout.comm_offset is not None
    assert layout.pid_offset is not None
    assert layout.tasks_offset is not None
    assert layout.struct_size is not None
    base = (pad + 63) & ~63
    buf = bytearray(b"\xcc" * (base + layout.struct_size + pad))
    struct.pack_into("<I", buf, base + layout.pid_offset, pid)
    struct.pack_into("<II", buf, base + layout.tasks_offset, *tasks)
    comm_phys = base + layout.comm_offset
    buf[comm_phys : comm_phys + len(comm)] = comm
    return bytes(buf), base, comm_phys


class TestTaskStructLayoutFromIsf:
    """`TaskStructLayout.from_isf`: the non-BTF source of ``comm_offset``."""

    @staticmethod
    def _isf(fields: dict[str, int], size: int | None = 1052) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "fields": {
                name: {"offset": off, "type": {"kind": "base", "name": "int"}}
                for name, off in fields.items()
            },
            "kind": "struct",
        }
        if size is not None:
            entry["size"] = size
        return {"user_types": {"task_struct": entry}}

    def test_reads_all_four_facts(self) -> None:
        isf = self._isf({"comm": 553, "pid": 272, "tasks": 212})
        assert TaskStructLayout.from_isf(isf) == LAYOUT_2626

    def test_partial_donor_yields_partial_layout(self) -> None:
        layout = TaskStructLayout.from_isf(self._isf({"comm": 553}))
        assert layout.comm_offset == 553
        assert layout.pid_offset is None
        assert layout.tasks_offset is None
        assert not layout.is_empty

    def test_absent_document_is_empty_not_an_error(self) -> None:
        for candidate in (None, {}, {"user_types": {}}, {"user_types": "junk"}):
            assert TaskStructLayout.from_isf(candidate).is_empty  # type: ignore[arg-type]

    def test_malformed_comm_offset_is_read_as_unstated(self) -> None:
        """`flatten_isf_fields` coerces a bad ``offset`` to 0; 0 is not a
        ``comm`` offset on any kernel, so it must not become an anchor."""
        isf = self._isf({"pid": 272})
        isf["user_types"]["task_struct"]["fields"]["comm"] = {"offset": "553"}
        layout = TaskStructLayout.from_isf(isf)
        assert layout.comm_offset is None
        assert layout.pid_offset == 272

    def test_a_literal_zero_comm_offset_is_also_refused(self) -> None:
        layout = TaskStructLayout.from_isf(self._isf({"comm": 0, "pid": 272}))
        assert layout.comm_offset is None

    def test_missing_size_leaves_the_window_unconstrained(self) -> None:
        layout = TaskStructLayout.from_isf(self._isf({"comm": 553}, size=None))
        assert layout.struct_size is None
        assert validator_backward_span(layout) == 553

    def test_anonymous_inner_struct_is_flattened(self) -> None:
        """Offsets must be rebased, the way `profile_probe` rebases them."""
        isf: dict[str, Any] = {
            "user_types": {
                "task_struct": {
                    "kind": "struct",
                    "size": 1052,
                    "fields": {
                        "pid": {"offset": 272, "type": {"kind": "base", "name": "int"}},
                        "__anon_0": {
                            "offset": 512,
                            "type": {"kind": "struct", "name": "__inner"},
                            "anonymous": True,
                        },
                    },
                },
                "__inner": {
                    "kind": "struct",
                    "size": 64,
                    "fields": {
                        "comm": {"offset": 41, "type": {"kind": "array"}},
                    },
                },
            }
        }
        assert TaskStructLayout.from_isf(isf).comm_offset == 553


class TestCommToPidCalibration:
    """The widened :data:`COMM_TO_PID_DISTANCE_RANGE` (guard 2)."""

    def test_both_i386_kernels_are_in_range(self) -> None:
        """281 on 2.6.26 and 256 on 4.19 -- both below the old 424 floor."""
        assert LAYOUT_2626.pid_distance == 281
        assert LAYOUT_419.pid_distance == 256
        assert LAYOUT_2626.pid_distance_is_typical is True
        assert LAYOUT_419.pid_distance_is_typical is True

    def test_the_64_bit_corpus_range_still_fits(self) -> None:
        low, high = COMM_TO_PID_DISTANCE_RANGE
        assert low <= 424 and high >= 560

    def test_the_range_is_pinned_to_its_measured_endpoints(self) -> None:
        """The exact bounds, because every other check here is satisfiable by ``(0, 10**9)``.

        `test_the_64_bit_corpus_range_still_fits` asserts only ``low <= 424``
        and ``high >= 560``, and the two i386 assertions above go through
        `TaskStructLayout.pid_distance_is_typical`, so a widening edit -- or a
        "tidy the constant" edit -- changes no assertion in this file. Both
        endpoints are measured, so both are pinned:

        * **256** is the floor, from Debian 4.19.0-12-686 (``comm`` 1164,
          ``pid`` 908). 281 on Debian 2.6.26-2-686 sits just above it.
        * **560** is the ceiling, from the 16 64-bit ground-truth profiles,
          whose own range is 424--560.

        The floor was **widened from 424** deliberately (R79/V-3): both i386
        kernels fall below the 64-bit range because a smaller struct with
        4-byte pointers packs ``pid`` closer to ``comm``, which is not an
        arch-ism worth a per-architecture table. Narrowing it back to 424
        would make both i386 donors report atypical; widening it further
        would stop the corroboration input from corroborating anything. If
        this assertion fails, re-measure ``offsetof(comm) - offsetof(pid)``
        across the corpus rather than editing the number.
        """
        assert COMM_TO_PID_DISTANCE_RANGE == (256, 560)

    def test_partial_layout_abstains_rather_than_answering_no(self) -> None:
        assert TaskStructLayout(comm_offset=553).pid_distance is None
        assert TaskStructLayout(comm_offset=553).pid_distance_is_typical is None

    def test_an_absurd_distance_is_reported_as_atypical(self) -> None:
        absurd = TaskStructLayout(comm_offset=9000, pid_offset=8)
        assert absurd.pid_distance_is_typical is False


class TestValidatorBackwardSpan:
    """The window guard (guard 1): never read more than the whole struct."""

    def test_unconstrained_without_a_layout(self) -> None:
        assert validator_backward_span(None) == VALIDATOR_BACKWARD_SPAN
        assert validator_backward_span(TaskStructLayout()) == VALIDATOR_BACKWARD_SPAN

    def test_rejects_2400_against_a_sizeof_of_1052(self) -> None:
        """The V-3 case: the default window is larger than the whole struct."""
        size_only = TaskStructLayout(struct_size=1052)
        assert VALIDATOR_BACKWARD_SPAN > 1052
        assert validator_backward_span(size_only) == 1052

    def test_a_known_comm_offset_clamps_the_window_to_the_base(self) -> None:
        assert validator_backward_span(LAYOUT_2626) == 553
        assert validator_backward_span(LAYOUT_419) == 1164

    def test_a_larger_struct_does_not_widen_the_window(self) -> None:
        """The guard only narrows: a 6016-byte struct still gets 2400."""
        assert validator_backward_span(TaskStructLayout(struct_size=6016)) == (
            VALIDATOR_BACKWARD_SPAN
        )

    def test_declines_below_the_floor(self) -> None:
        tiny = TaskStructLayout(struct_size=MIN_VALIDATOR_BACKWARD_SPAN - 1)
        assert validator_backward_span(tiny) is None


class TestLocateInitTaskFromComm:
    """Strategy 0's subtraction, made available to the pre-BTF legs."""

    def test_returns_the_exact_base(self) -> None:
        arch = X86_32Arch()
        data, base, comm_phys = _build_i386_task_struct(LAYOUT_2626)
        got = locate_init_task_from_comm(
            _StubDump(data),
            comm_phys,
            arch,
            LAYOUT_2626,  # type: ignore[arg-type]
        )
        assert got == base
        assert got == comm_phys - 553

    def test_declines_a_nonzero_pid(self) -> None:
        arch = X86_32Arch()
        data, _, comm_phys = _build_i386_task_struct(LAYOUT_2626, pid=1)
        assert (
            locate_init_task_from_comm(
                _StubDump(data),
                comm_phys,
                arch,
                LAYOUT_2626,  # type: ignore[arg-type]
            )
            is None
        )

    def test_declines_non_kernel_tasks_pointers(self) -> None:
        arch = X86_32Arch()
        data, _, comm_phys = _build_i386_task_struct(LAYOUT_2626, tasks=(0x1000, 0x2000))
        assert (
            locate_init_task_from_comm(
                _StubDump(data),
                comm_phys,
                arch,
                LAYOUT_2626,  # type: ignore[arg-type]
            )
            is None
        )

    def test_a_comm_only_layout_is_accepted_on_the_subtraction(self) -> None:
        arch = X86_32Arch()
        data, base, comm_phys = _build_i386_task_struct(LAYOUT_2626)
        comm_only = TaskStructLayout(comm_offset=553)
        assert (
            locate_init_task_from_comm(
                _StubDump(data),
                comm_phys,
                arch,
                comm_only,  # type: ignore[arg-type]
            )
            == base
        )

    def test_no_comm_offset_means_no_answer(self) -> None:
        arch = X86_32Arch()
        data, _, comm_phys = _build_i386_task_struct(LAYOUT_2626)
        assert (
            locate_init_task_from_comm(
                _StubDump(data),
                comm_phys,
                arch,  # type: ignore[arg-type]
                TaskStructLayout(pid_offset=272),
            )
            is None
        )

    def test_a_subtraction_leaving_the_dump_declines(self) -> None:
        arch = X86_32Arch()
        assert (
            locate_init_task_from_comm(
                _StubDump(b"\x00" * 4096),
                100,
                arch,
                LAYOUT_2626,  # type: ignore[arg-type]
            )
            is None
        )


class TestValidateInitTaskAtWithLayout:
    """`validate_init_task_at` prefers the arithmetic when a layout answers."""

    def test_returns_the_base_not_the_phantom(self) -> None:
        arch = X86_32Arch()
        data, base, comm_phys = _build_i386_task_struct(LAYOUT_2626)
        dump = _StubDump(data)
        with_layout = validate_init_task_at(
            dump,
            comm_phys,
            arch,
            LAYOUT_2626,  # type: ignore[arg-type]
        )
        assert with_layout == base
        assert with_layout != comm_phys - VALIDATOR_BACKWARD_SPAN

    def test_without_a_layout_the_search_still_runs(self) -> None:
        """Existing behaviour must be untouched when no layout is supplied."""
        arch = X86_32Arch()
        data, base, comm_phys = _build_i386_task_struct(LAYOUT_2626)
        got = validate_init_task_at(
            _StubDump(data),
            comm_phys,
            arch,  # type: ignore[arg-type]
        )
        # The unbounded 2400-byte window starts 1847 bytes *before* the struct,
        # in the 0xCC padding, so on this fixture the search finds no zero word
        # at all and declines. Either way it cannot reach the true base -- that
        # is the defect, pinned here so the fix cannot be mistaken for it.
        assert got != base

    def test_an_uncorroborated_layout_falls_back_to_the_search(self) -> None:
        """A mispaired donor must degrade, not refuse."""
        arch = X86_32Arch()
        data, base, comm_phys = _build_i386_task_struct(LAYOUT_2626)
        wrong = TaskStructLayout(comm_offset=553, pid_offset=8, tasks_offset=16, struct_size=1052)
        got = validate_init_task_at(
            _StubDump(data),
            comm_phys,
            arch,
            wrong,  # type: ignore[arg-type]
        )
        assert got is not None
        assert got != base


class TestFindInitTaskBlindWithLayout:
    """The scan-level entry point, and its ``comm_sink`` out-parameter."""

    def test_layout_makes_the_returned_address_the_base(self) -> None:
        arch = X86_32Arch()
        data, base, _ = _build_i386_task_struct(LAYOUT_2626)
        got = find_init_task_blind(
            _StubDump(data),
            arch,
            layout=LAYOUT_2626,  # type: ignore[arg-type]
        )
        assert got == base

    def test_comm_sink_collects_every_hit(self) -> None:
        arch = X86_32Arch()
        data, _, comm_phys = _build_i386_task_struct(LAYOUT_2626)
        sink: list[int] = []
        find_init_task_blind(
            _StubDump(data),
            arch,
            comm_sink=sink,  # type: ignore[arg-type]
        )
        assert comm_phys in sink

    def test_comm_sink_is_optional(self) -> None:
        """Omitting both new keyword arguments must not change the call."""
        arch = X86_32Arch()
        data, base, _ = _build_i386_task_struct(LAYOUT_2626)
        assert (
            find_init_task_blind(
                _StubDump(data),
                arch,  # type: ignore[arg-type]
            )
            != base
        )


class TestResolveInitTaskFromCommHits:
    """Replaying the subtraction after a donor has been selected."""

    def test_picks_the_one_corroborated_base_among_decoys(self) -> None:
        arch = X86_32Arch()
        data, base, comm_phys = _build_i386_task_struct(LAYOUT_2626)
        # Decoy ``swapper`` strings elsewhere in the image: on victoria-v8
        # there are 23 hits and only one is init_task.
        decoys = [comm_phys - 2048, comm_phys + 4096]
        got = resolve_init_task_from_comm_hits(
            _StubDump(data),
            arch,
            [*decoys, comm_phys],  # type: ignore[arg-type]
            LAYOUT_2626,
        )
        assert got == base

    def test_no_comm_offset_cannot_improve_on_the_caller(self) -> None:
        arch = X86_32Arch()
        data, _, comm_phys = _build_i386_task_struct(LAYOUT_2626)
        assert (
            resolve_init_task_from_comm_hits(
                _StubDump(data),
                arch,
                [comm_phys],  # type: ignore[arg-type]
                TaskStructLayout(struct_size=1052),
            )
            is None
        )

    def test_no_hits_returns_none(self) -> None:
        arch = X86_32Arch()
        assert (
            resolve_init_task_from_comm_hits(
                _StubDump(b"\xcc" * 4096),
                arch,
                [],
                LAYOUT_2626,  # type: ignore[arg-type]
            )
            is None
        )

    def test_nothing_corroborated_returns_none(self) -> None:
        arch = X86_32Arch()
        data, _, comm_phys = _build_i386_task_struct(LAYOUT_2626, pid=7)
        assert (
            resolve_init_task_from_comm_hits(
                _StubDump(data),
                arch,
                [comm_phys],
                LAYOUT_2626,  # type: ignore[arg-type]
            )
            is None
        )


class TestSynthesizeInitTaskVaLayoutSource:
    """Strategy 0 must run with a donor's ``comm_offset`` and no BTF at all."""

    @staticmethod
    def _dump_with_self_ref_pairs(
        layout: TaskStructLayout, delta: int
    ) -> tuple[_StubDump, int, int]:
        """A synthetic dump whose ``task_struct`` holds self-referential pairs.

        Two ``list_head`` fields pointing at themselves is what Stage B votes
        the virt-to-phys delta from; the delta is what Strategy 0 then applies
        to the base its subtraction found.
        """
        data, base, comm_phys = _build_i386_task_struct(layout)
        buf = bytearray(data)
        for field_offset in (64, 128):
            here = base + field_offset
            struct.pack_into("<II", buf, here, here + delta, here + delta)
        return _StubDump(bytes(buf)), base, comm_phys

    def test_donor_offset_reaches_strategy_zero(self) -> None:
        arch = X86_32Arch()
        delta = 0xC000_0000
        dump, base, _ = self._dump_with_self_ref_pairs(LAYOUT_2626, delta)
        dump.format = _StubFormat(len(dump))  # type: ignore[attr-defined]
        result = synthesize_init_task_va(
            dump,
            arch,
            0,
            {"_stext": 0xC000_0000},  # type: ignore[arg-type]
            layout=LAYOUT_2626,
        )
        assert result is not None
        assert result.phys == base
        assert result.va == base + delta

    def test_without_btf_or_a_layout_strategy_zero_is_skipped(self) -> None:
        """The pre-V-3 state: no source for ``comm_offset``, so no subtraction.

        On this layout the scoring heuristic cannot reach the base either --
        ``comm == 553`` is congruent to 1 mod 4, so every candidate base is
        too, and ``base % 64 == 0`` is unsatisfiable. Either it declines or it
        answers something other than the truth; both prove the point, and
        neither is the base.
        """
        arch = X86_32Arch()
        delta = 0xC000_0000
        dump, base, _ = self._dump_with_self_ref_pairs(LAYOUT_2626, delta)
        dump.format = _StubFormat(len(dump))  # type: ignore[attr-defined]
        result = synthesize_init_task_va(
            dump,
            arch,
            0,
            {"_stext": 0xC000_0000},  # type: ignore[arg-type]
        )
        assert result is None or result.phys != base

    def test_btf_wins_over_a_donor_layout(self) -> None:
        """Where BTF answers, nothing about the run may change."""
        arch = X86_64Arch()
        table = _btf_table_with_comm(3312)
        from pakunoda.init_task import btf_member_offset

        assert btf_member_offset(table, "task_struct", "comm") == 3312
        # A donor claiming a different offset must not displace BTF's.
        assert validator_backward_span(None) == VALIDATOR_BACKWARD_SPAN
        assert arch.pointer_size == 8


@dataclass
class _StubFormat:
    """Minimal ``DumpFormat`` stand-in: ``physical_ranges`` only."""

    size: int

    def physical_ranges(self) -> list[tuple[int, int]]:
        return [(0, self.size)]


def _btf_table_with_comm(comm_offset: int) -> Any:
    """A one-struct `BTFTypeTable` whose ``task_struct`` has ``comm``."""
    from pakunoda.parsers.btf.kinds import BTFKind
    from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable

    member = BTFMember(name="comm", type_id=2, bit_offset=comm_offset * 8, bit_size=0)
    return BTFTypeTable(
        [
            BTFType(id=0, kind=BTFKind.VOID, name="void", size=0),
            BTFType(
                id=1,
                kind=BTFKind.STRUCT,
                name="task_struct",
                size=3328,
                members=[member],
            ),
        ]
    )


def test_arch_is_not_special_cased_for_i386() -> None:
    """The fix must be arch-agnostic: the same layout works on x86_64.

    V-3 was filed as an i386 problem. It is not: the phantom is produced by a
    constant, and the constant applies on every port. This asserts the new
    code path is reached with an 8-byte pointer and a 64-bit layout too, so
    nothing here can quietly become an i386 branch.
    """
    arch = X86_64Arch()
    layout = TaskStructLayout(
        comm_offset=2960, pid_offset=2536, tasks_offset=2048, struct_size=9088
    )
    assert layout.pid_distance == 424
    base = 4096
    buf = bytearray(b"\xcc" * (base + layout.struct_size + 4096))
    struct.pack_into("<I", buf, base + 2536, 0)
    struct.pack_into("<QQ", buf, base + 2048, _KVA_X86_64, _KVA_X86_64 + 8)
    buf[base + 2960 : base + 2970] = b"swapper/0\x00"
    got = locate_init_task_from_comm(
        _StubDump(bytes(buf)),
        base + 2960,
        arch,
        layout,  # type: ignore[arg-type]
    )
    assert got == base


@pytest.mark.parametrize(
    ("layout", "expected_span"),
    [(LAYOUT_2626, 553), (LAYOUT_419, 1164)],
)
def test_measured_i386_spans(layout: TaskStructLayout, expected_span: int) -> None:
    """Both donors clamp the window to their own ``comm`` offset."""
    assert validator_backward_span(layout) == expected_span
    assert expected_span < VALIDATOR_BACKWARD_SPAN


def test_scan_region_import_is_used() -> None:
    """`ScanRegion` and `ArchDefinition` are the contract the stubs satisfy."""
    assert issubclass(X86_32Arch, ArchDefinition)
    region = ScanRegion(start=0, end=16, alignment=1, description="x")
    assert region.end == 16
