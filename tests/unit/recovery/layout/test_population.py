"""Population rules of `pakunoda.recovery.layout.population` over a synthetic task ring.

`_RingBuilder` lays out init_task, PID 1, kthreadd and 32 further tasks
(kernel threads, processes and threads of a process) in a `FakeReads`, with
every ``task_struct`` offset configurable, so each test states one
departure from a healthy ring and checks the solver's exact verdict. The
same ring is built for 8- and 4-byte pointers and both byte orders through
the project's own architecture objects.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Literal

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.mips import MIPS32BEArch
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.layout_claims import LayoutClaim, LayoutTier
from pakunoda.core.reads import canonical_pointer as _canonical
from pakunoda.recovery.layout import population
from pakunoda.recovery.layout.population import (
    ALLOCATION_STRIDE_EVIDENCE,
    MIN_TASKS,
    PF_KTHREAD,
    PF_WQ_WORKER,
    PID_MAX_LIMIT,
    POPULATION_AMBIGUOUS_WARNING,
    POPULATION_CRED_SLOT_WARNING,
    POPULATION_CRED_UNREADABLE_WARNING,
    POPULATION_KTHREADD_COMM_WARNING,
    POPULATION_KTHREADD_WARNING,
    POPULATION_MISSING_ANCHOR_WARNING,
    POPULATION_MISSING_SYMBOL_WARNING,
    POPULATION_NO_SURVIVOR_WARNING,
    POPULATION_PINS,
    POPULATION_RING_BROKEN_WARNING,
    POPULATION_TOO_FEW_TASKS_WARNING,
    PROMOTED_SOURCE,
    SOURCE,
    _anchor_widths,
    _build_ring,
    _consistency_floor,
    _decide,
    _FlagsSweep,
    _follow,
    _inside_a_pointer,
    _mm_pgd_shape,
    _mm_pgd_shape_holds,
    _mm_points_outside_own_task,
    _mm_population_holds,
    _mm_trio_matches,
    _octet_consistent,
    _pgd_note,
    _pid_population_holds,
    _Ring,
    _ring_nodes,
    _ring_stride_claims,
    _sample_limit,
    recover_population_layout,
)
from tests.unit.recovery.synthetic_swept import FakeReads

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

ARCHES: tuple[ArchDefinition, ...] = (X86_64Arch(), AArch64Arch(), X86_32Arch(), MIPS32BEArch())

#: Tag bits a PAC/MTE kernel leaves in the top byte of a stored pointer.
_PAC_TAG = 0x3A00_0000_0000_0000

_STRIDE = 0x2000
_CRED_STRIDE = 0x100
_EXTRA_TASKS = 32


@dataclass(frozen=True)
class Layout:
    """``task_struct`` offsets of the synthetic kernel; ``tgid``/``active_mm`` follow their pair."""

    flags: int = 0x10
    tasks: int = 0x3A0
    mm: int = 0x400
    pid: int = 0x4E0
    real_parent: int = 0x508
    parent: int = 0x510
    group_leader: int = 0x520
    real_cred: int = 0x5D8
    cred: int = 0x5E0
    comm: int = 0x5F0
    cred_uid: int = 0x4

    def anchors(self, *members: str) -> dict[tuple[str, str], int]:
        """The anchor leg's claims for *members* (``tasks`` and ``comm`` always)."""
        wanted = {"tasks", "comm", *members}
        return {("task_struct", m): getattr(self, m) for m in wanted}


@dataclass
class _Spec:
    """One task to lay out."""

    pid: int
    comm: bytes
    kthread: bool = False
    tgid: int | None = None
    cred: int = 0
    exiting: bool = False
    rescuer: bool = False


@dataclass
class _RingBuilder:
    """Lays the task ring and its creds out in a `FakeReads` for *arch*."""

    arch: ArchDefinition
    layout: Layout = field(default_factory=Layout)
    tag: int = 0
    extra: int = _EXTRA_TASKS
    specs: list[_Spec] = field(init=False)
    reads: FakeReads = field(init=False)

    def __post_init__(self) -> None:
        order: Literal["little", "big"] = "big" if self.arch.endianness.value == ">" else "little"
        self.reads = FakeReads(byteorder=order, word_bytes=self.arch.pointer_size)
        self.specs = self._population()

    # -- addresses -------------------------------------------------------

    @property
    def base(self) -> int:
        return 0xFFFF_8000_1000_0000 if self.arch.pointer_size == 8 else 0xC100_0000

    def task_va(self, index: int) -> int:
        return self.base + index * _STRIDE

    def mm_va(self, index: int) -> int:
        return self.base + 0x0100_0000 + index * 0x1000

    def cred_va(self, index: int) -> int:
        return self.base + 0x0200_0000 + index * _CRED_STRIDE

    def stored(self, va: int) -> int:
        """*va* as the kernel would store it: tagged on a PAC/MTE image."""
        return (va & 0x00FF_FFFF_FFFF_FFFF) | self.tag if va and self.tag else va

    @property
    def symbols(self) -> dict[str, int]:
        return {
            "init_task": self.task_va(0),
            "kthreadd_task": self.base + 0x0300_0000,
            "init_cred": self.cred_va(0),
            "init_mm": self.mm_va(0),
        }

    # -- population ------------------------------------------------------

    def _population(self) -> list[_Spec]:
        specs = [
            _Spec(0, b"swapper/0", kthread=True),
            _Spec(1, b"systemd", cred=0),
            _Spec(2, b"kthreadd", kthread=True),
        ]
        pid = 3
        for i in range(self.extra):
            if i % 3 == 0:
                name = b"kworker/%d" % i if i % 2 else b"rcu_gp%d" % i
                specs.append(_Spec(pid, name, kthread=True, rescuer=i % 4 == 0))
            elif i % 3 == 1:
                specs.append(_Spec(pid, b"proc%d" % i, cred=1 + (i // 3) % 2))
            else:
                specs.append(_Spec(pid, b"thread%d" % i, tgid=pid - 1, cred=specs[-1].cred))
            pid += 1
        return specs

    def build(self) -> FakeReads:
        for index, spec in enumerate(self.specs):
            self._lay_task(index, spec)
        for index in range(3):
            self._lay_cred(index, (0, 1000, 33)[index])
        self.reads.put(self.symbols["kthreadd_task"], self.stored(self.task_va(2)))
        return self.reads

    def _lay_task(self, index: int, spec: _Spec) -> None:
        lay, va, put = self.layout, self.task_va(index), self.reads.put
        self.reads.map(va, _STRIDE)
        put(va + lay.pid, spec.pid, 4)
        put(va + lay.pid + 4, spec.tgid if spec.tgid is not None else spec.pid, 4)
        worker = PF_WQ_WORKER if spec.comm.startswith(b"kworker/") or spec.rescuer else 0
        put(va + lay.flags, PF_KTHREAD | worker if spec.kthread else 0x0040_0100, 4)
        self.reads.put_bytes(va + lay.comm, spec.comm.ljust(16, b"\x00"))
        self._lay_links(index, va)
        self._lay_mm(index, spec, va)
        leader = index if spec.tgid is None else index - 1
        put(va + lay.group_leader, self.stored(self.task_va(leader)))
        parent = 0 if index <= 1 else (2 if spec.kthread else 1)
        for member in ("real_parent", "parent"):
            put(va + getattr(lay, member), self.stored(self.task_va(parent)))
        for member in ("real_cred", "cred"):
            put(va + getattr(lay, member), self.stored(self.cred_va(spec.cred)))

    def _lay_links(self, index: int, va: int) -> None:
        nxt = self.task_va((index + 1) % len(self.specs)) + self.layout.tasks
        prev = self.task_va((index - 1) % len(self.specs)) + self.layout.tasks
        self.reads.put_words(va + self.layout.tasks, self.stored(nxt), self.stored(prev))

    def _lay_mm(self, index: int, spec: _Spec, va: int) -> None:
        """``mm``/``active_mm``: own for a process, the leader's for a thread, borrowed by kthreads.

        A kthread borrows one only while it runs, so every second kthread reads NULL.
        """
        owner = index if spec.tgid is None else index - 1
        if index == 0:
            mm, active = 0, self.mm_va(0)
        elif spec.kthread:
            mm, active = 0, (self.mm_va(1) if index % 2 else 0)  # borrowed only while running
        elif spec.exiting:
            mm, active = 0, self.mm_va(owner)
        else:
            mm = active = self.mm_va(owner)
        self.reads.put_words(va + self.layout.mm, self.stored(mm), self.stored(active))

    def _lay_cred(self, index: int, uid: int) -> None:
        va = self.cred_va(index)
        self.reads.map(va, _CRED_STRIDE)
        self.reads.put(va, 7, 4)
        for k in range(8):
            self.reads.put(va + self.layout.cred_uid + 4 * k, uid if k % 2 == 0 else uid + 1, 4)

    # -- running ---------------------------------------------------------

    def solve(self, *anchored: str, **kw: object) -> tuple[dict[str, LayoutClaim], tuple[str, ...]]:
        anchors = self.layout.anchors(*anchored)
        claims, refusals = recover_population_layout(
            reads=self.reads,
            arch=self.arch,
            symbols=self.symbols,
            anchors=anchors,
            **kw,  # type: ignore[arg-type]
        )
        return {c.describe(): c for c in claims}, refusals


_FULL = ("group_leader", "real_parent", "parent", "real_cred", "cred")


def _extend_octets(builder: _RingBuilder, *, words: int) -> None:
    """Continue each cred's uid/gid alternation past the octet, to *words* ids in all."""
    for index, uid in enumerate((0, 1000, 33)):
        for k in range(8, words):
            builder.reads.put(
                builder.cred_va(index) + builder.layout.cred_uid + 4 * k,
                uid if k % 2 == 0 else uid + 1,
                4,
            )


def _healthy(arch: ArchDefinition, **kw: object) -> _RingBuilder:
    builder = _RingBuilder(arch, **kw)  # type: ignore[arg-type]
    builder.build()
    return builder


def _expect_pins(claims: dict[str, LayoutClaim], layout: Layout) -> None:
    expected = {
        "task_struct.pid": layout.pid,
        "task_struct.tgid": layout.pid + 4,
        "task_struct.mm": layout.mm,
        "task_struct.flags": layout.flags,
        "cred.uid": layout.cred_uid,
        "cred.gid": layout.cred_uid + 4,
    }
    for name, offset in expected.items():
        assert claims[name].offset == offset, name
        assert claims[name].tier is LayoutTier.POPULATION
        assert claims[name].source == SOURCE


class TestHappyPath:
    @pytest.mark.parametrize("arch", ARCHES, ids=[a.name for a in ARCHES])
    def test_pins_every_population_member_on_each_architecture(self, arch: ArchDefinition) -> None:
        builder = _healthy(arch)
        claims, refusals = builder.solve(*_FULL)
        assert refusals == ()
        _expect_pins(claims, builder.layout)
        assert claims["task_struct.active_mm"].offset == builder.layout.mm + arch.pointer_size
        assert claims["task_struct.pid"].witnesses == 3 + _EXTRA_TASKS

    def test_evidence_names_the_trio_and_the_ring(self) -> None:
        claims, _ = _healthy(X86_64Arch()).solve(*_FULL)
        assert claims["task_struct.pid"].evidence == (
            "pid: 0/1/2 on init/pid1/kthreadd, 35 distinct over 35 tasks, "
            "tgid==pid iff group_leader==self",
        )
        assert claims["task_struct.tgid"].evidence[0].startswith("tgid: 0/1/2")
        assert "init_task.active_mm &init_mm" in claims["task_struct.mm"].evidence[0]
        assert claims["task_struct.flags"].evidence == (
            "flags: PF_KTHREAD set iff mm == NULL on 35/35 tasks, "
            "PF_WQ_WORKER on every kworker/* and only on kthreads on 35/35",
        )
        assert "3 distinct uids, init_cred uid 0" in claims["cred.uid"].evidence[0]

    def test_promotes_group_leader_to_exact_and_parents_to_ordinal(self) -> None:
        builder = _healthy(X86_64Arch())
        claims, _ = builder.solve(*_FULL)
        leader = claims["task_struct.group_leader"]
        assert (leader.tier, leader.source, leader.offset) == (
            LayoutTier.EXACT,
            PROMOTED_SOURCE,
            builder.layout.group_leader,
        )
        for member in ("real_parent", "parent"):
            claim = claims[f"task_struct.{member}"]
            assert (claim.tier, claim.source) == (LayoutTier.ORDINAL, PROMOTED_SOURCE)
            assert claim.witnesses == 3 + _EXTRA_TASKS

    def test_a_relocated_layout_is_found_where_it_lies(self) -> None:
        layout = Layout(
            flags=0x2C,
            tasks=0x7F0,
            mm=0x870,
            pid=0x9A0,
            real_parent=0x9C8,
            parent=0x9D0,
            group_leader=0x9E0,
            real_cred=0xAE8,
            cred=0xAF0,
            comm=0xB00,
            cred_uid=0x18,
        )
        builder = _healthy(X86_64Arch(), layout=layout)
        claims, refusals = builder.solve(*_FULL)
        assert refusals == ()
        _expect_pins(claims, layout)


class TestWithoutOptionalAnchors:
    def test_cred_is_found_through_init_cred_and_pid_without_group_leader(self) -> None:
        builder = _healthy(X86_64Arch())
        claims, refusals = builder.solve()
        assert refusals == ()
        _expect_pins(claims, builder.layout)
        assert "group_leader" not in claims["task_struct.pid"].evidence[0]
        assert "task_struct.group_leader" not in claims

    def test_a_cred_slot_count_other_than_one_or_two_refuses_cred_uid(self) -> None:
        builder = _healthy(X86_64Arch())
        for index in range(len(builder.specs)):
            va = builder.task_va(index)
            builder.reads.put(va + 0x700, builder.reads.word(va + builder.layout.cred) or 0)
        claims, refusals = builder.solve()
        assert "cred.uid" not in claims
        assert refusals == (POPULATION_CRED_SLOT_WARNING.format(3, "0x5d8, 0x5e0, 0x700"),)


class TestCredOctet:
    """The six ids after ``gid`` ride on the octet rule, ORDINAL by declaration order."""

    _ORDINAL = ("suid", "sgid", "euid", "egid", "fsuid", "fsgid")

    def test_every_id_of_the_verified_octet_is_claimed_in_declaration_order(self) -> None:
        builder = _healthy(X86_64Arch())
        claims, _ = builder.solve()
        base = builder.layout.cred_uid
        for index, name in enumerate(self._ORDINAL, start=2):
            claim = claims[f"cred.{name}"]
            assert claim.offset == base + 4 * index, name
            assert claim.width == 4
            assert claim.tier is LayoutTier.ORDINAL
            assert claim.source == SOURCE
            assert claim.witnesses == claims["cred.uid"].witnesses
            assert "ordinal by declaration order" in claim.evidence[0]

    def test_the_octet_is_withheld_with_uid(self) -> None:
        builder = _healthy(X86_64Arch())
        for index in range(len(builder.specs)):
            va = builder.task_va(index)
            builder.reads.put(va + 0x700, builder.reads.word(va + builder.layout.cred) or 0)
        claims, _ = builder.solve()
        assert not any(name.startswith("cred.") for name in claims)


class TestTolerance:
    def test_one_exiting_task_is_tolerated(self) -> None:
        builder = _RingBuilder(X86_64Arch())
        builder.specs[10].exiting = True
        builder.build()
        claims, refusals = builder.solve(*_FULL)
        assert refusals == ()
        _expect_pins(claims, builder.layout)
        assert claims["task_struct.flags"].evidence == (
            "flags: PF_KTHREAD set iff mm == NULL on 34/35 tasks, "
            "PF_WQ_WORKER on every kworker/* and only on kthreads on 35/35",
        )

    def test_two_exiting_tasks_exceed_one_percent_of_35(self) -> None:
        builder = _RingBuilder(X86_64Arch())
        builder.specs[10].exiting = builder.specs[13].exiting = True
        builder.build()
        claims, refusals = builder.solve(*_FULL)
        assert "task_struct.flags" not in claims
        assert POPULATION_NO_SURVIVOR_WARNING.format("flags", 35) in refusals

    def test_a_torn_next_link_is_bridged_by_prev(self) -> None:
        builder = _healthy(X86_64Arch())
        builder.reads.put(builder.task_va(7) + builder.layout.tasks, 0)
        claims, refusals = builder.solve(*_FULL)
        assert refusals == ()
        _expect_pins(claims, builder.layout)

    def test_a_smeared_prev_link_does_not_disturb_the_next_walk(self) -> None:
        builder = _healthy(X86_64Arch())
        builder.reads.put(builder.task_va(7) + builder.layout.tasks + 8, 0xFFFF_8000_DEAD_0000)
        claims, refusals = builder.solve(*_FULL)
        assert refusals == ()
        _expect_pins(claims, builder.layout)

    def test_torn_both_ways_refuses(self) -> None:
        builder = _healthy(X86_64Arch())
        builder.reads.put(builder.task_va(7) + builder.layout.tasks, 0)
        builder.reads.put(builder.task_va(9) + builder.layout.tasks + 8, 0)
        assert builder.solve(*_FULL) == ({}, (POPULATION_RING_BROKEN_WARNING,))


class TestFlagsRule:
    def test_an_all_ones_word_on_every_kthread_is_no_flags_word(self) -> None:
        """``addr_limit`` reads ``KERNEL_DS`` (all ones) on kthreads and a low value elsewhere.

        Laid in the low half of an otherwise zero word, so the containing
        word is no kernel address and only the top-bit invariant can refuse it.
        """
        builder = _healthy(X86_64Arch())
        for index, spec in enumerate(builder.specs):
            builder.reads.put(builder.task_va(index) + 0x700, 0xFFFF_FFFF if spec.kthread else 1, 4)
        claims, refusals = builder.solve(*_FULL)
        assert refusals == ()
        assert claims["task_struct.flags"].offset == builder.layout.flags

    def test_half_of_a_kthread_tracking_pointer_is_no_flags_word(self) -> None:
        """A shared ``init_files``-style pointer has bit 21 of its low half in step with kthreads.

        Laid as a full pointer, so the containing-word check is what refuses it.
        """
        builder = _healthy(X86_64Arch())
        for index, spec in enumerate(builder.specs):
            value = builder.base + (0x0020_0000 if spec.kthread else 0)
            builder.reads.put(builder.task_va(index) + 0x700, value)
        claims, refusals = builder.solve(*_FULL)
        assert refusals == ()
        assert claims["task_struct.flags"].offset == builder.layout.flags


class TestDeclines:
    def test_fewer_than_sixteen_tasks(self) -> None:
        builder = _healthy(X86_64Arch(), extra=MIN_TASKS - 4)
        claims, refusals = builder.solve(*_FULL)
        assert claims == {}
        assert refusals == (POPULATION_TOO_FEW_TASKS_WARNING.format(MIN_TASKS - 1),)

    def test_two_surviving_pid_slots_refuse_naming_both(self) -> None:
        builder = _healthy(X86_64Arch())
        decoy = 0x600
        for index in range(len(builder.specs)):
            va = builder.task_va(index)
            pair = builder.reads.raw(va + builder.layout.pid, 8)
            assert pair is not None
            builder.reads.put_bytes(va + decoy, pair)
        claims, refusals = builder.solve(*_FULL)
        assert "task_struct.pid" not in claims and "task_struct.tgid" not in claims
        assert POPULATION_AMBIGUOUS_WARNING.format("pid", 2, "0x4e0, 0x600") in refusals
        assert claims["task_struct.mm"].offset == builder.layout.mm

    def test_kthreadd_comm_mismatch(self) -> None:
        builder = _healthy(X86_64Arch())
        builder.reads.put_bytes(builder.task_va(2) + builder.layout.comm, b"kworker/u\x00")
        claims, refusals = builder.solve(*_FULL)
        assert claims == {}
        assert refusals == (
            POPULATION_KTHREADD_WARNING.format(builder.task_va(2), "kworker/u", "on the ring"),
        )

    def test_kthreadd_off_the_ring(self) -> None:
        builder = _healthy(X86_64Arch())
        builder.reads.put(builder.symbols["kthreadd_task"], builder.base + 0x0400_0000)
        _, refusals = builder.solve(*_FULL)
        assert refusals == (
            POPULATION_KTHREADD_WARNING.format(builder.base + 0x0400_0000, None, "not on the ring"),
        )

    def test_missing_anchor_and_symbol(self) -> None:
        builder = _healthy(X86_64Arch())
        anchors = builder.layout.anchors()
        del anchors[("task_struct", "comm")]
        _, refusals = recover_population_layout(
            reads=builder.reads, arch=builder.arch, symbols=builder.symbols, anchors=anchors
        )
        assert refusals == (POPULATION_MISSING_ANCHOR_WARNING.format("comm"),)
        symbols = {k: v for k, v in builder.symbols.items() if k != "kthreadd_task"}
        builder.reads.put_bytes(builder.task_va(2) + builder.layout.comm, b"kworker/u\x00")
        _, refusals = recover_population_layout(
            reads=builder.reads,
            arch=builder.arch,
            symbols=symbols,
            anchors=builder.layout.anchors(),
        )
        assert refusals == (POPULATION_MISSING_SYMBOL_WARNING.format("kthreadd_task"),)

    def test_missing_init_cred_withholds_only_cred_uid(self) -> None:
        builder = _healthy(X86_64Arch())
        symbols = {k: v for k, v in builder.symbols.items() if k != "init_cred"}
        found, refusals = recover_population_layout(
            reads=builder.reads,
            arch=builder.arch,
            symbols=symbols,
            anchors=builder.layout.anchors(*_FULL),
        )
        claims = {c.describe() for c in found}
        assert "cred.uid" not in claims and "task_struct.pid" in claims
        assert refusals == (POPULATION_MISSING_SYMBOL_WARNING.format("init_cred"),)

    def test_a_size_bound_below_pid_withholds_it(self) -> None:
        builder = _healthy(X86_64Arch(), layout=Layout(pid=0x700))
        claims, refusals = builder.solve(*_FULL, task_struct_bound=0x700)
        assert "task_struct.pid" not in claims
        assert POPULATION_NO_SURVIVOR_WARNING.format("pid", 35) in refusals
        assert claims["task_struct.mm"].offset == builder.layout.mm


_DECOY = 0x600
_PGD_OFF = 0x50


def _ring(builder: _RingBuilder, anchors: dict[tuple[str, str], int] | None = None) -> _Ring:
    ring = _build_ring(
        builder.reads,
        builder.arch,
        builder.symbols,
        anchors or builder.layout.anchors(*_FULL),
        None,
    )
    assert isinstance(ring, _Ring)
    return ring


def _copy_mm_pair_to(builder: _RingBuilder, decoy: int) -> None:
    """A second slot carrying the ``mm``/``active_mm`` pair on every task."""
    for index in range(len(builder.specs)):
        va = builder.task_va(index)
        pair = builder.reads.raw(va + builder.layout.mm, 2 * builder.arch.pointer_size)
        assert pair is not None
        builder.reads.put_bytes(va + decoy, pair)


def _lay_mm_structs(builder: _RingBuilder, *, misaligned: tuple[int, ...] = ()) -> None:
    """Every ``mm_struct`` the ring points at, with a page-aligned, readable ``pgd``."""
    for index in range(len(builder.specs)):
        mm, pgd = builder.mm_va(index), builder.base + 0x0400_0000 + index * 0x1000
        builder.reads.map(mm, 0x100)
        builder.reads.map(pgd, 0x1000)
        builder.reads.put(mm + _PGD_OFF, pgd + (8 if index in misaligned else 0))


def _pgd_anchors(builder: _RingBuilder) -> dict[tuple[str, str], int]:
    return {**builder.layout.anchors(*_FULL), ("mm_struct", "pgd"): _PGD_OFF}


class TestMmRule:
    """The three discriminators that separate ``mm``/``active_mm`` from its decoys."""

    def test_a_splice_like_pair_with_a_null_second_word_on_pid1_is_refused(self) -> None:
        builder = _healthy(X86_64Arch())
        _copy_mm_pair_to(builder, _DECOY)
        builder.reads.put(builder.task_va(1) + _DECOY + 8, 0)
        ring = _ring(builder)
        assert _mm_trio_matches(ring, builder.layout.mm)
        assert not _mm_trio_matches(ring, _DECOY)
        claims, refusals = builder.solve(*_FULL)
        assert claims["task_struct.mm"].offset == builder.layout.mm
        assert refusals == ()

    def test_a_pair_that_differs_on_pid1_is_refused(self) -> None:
        builder = _healthy(X86_64Arch())
        _copy_mm_pair_to(builder, _DECOY)
        builder.reads.put(builder.task_va(1) + _DECOY + 8, builder.mm_va(2))
        assert not _mm_trio_matches(_ring(builder), _DECOY)
        claims, _ = builder.solve(*_FULL)
        assert claims["task_struct.mm"].offset == builder.layout.mm

    def test_a_self_pointing_pair_is_refused(self) -> None:
        builder = _healthy(X86_64Arch())
        for index in range(len(builder.specs)):
            va = builder.task_va(index)
            inside = 0 if builder.specs[index].kthread else va + _DECOY
            builder.reads.put_words(va + _DECOY, inside, inside)
        ring = _ring(builder)
        assert _mm_trio_matches(ring, _DECOY) and not _mm_points_outside_own_task(ring, _DECOY)
        assert _mm_points_outside_own_task(ring, builder.layout.mm)
        claims, refusals = builder.solve(*_FULL)
        assert claims["task_struct.mm"].offset == builder.layout.mm
        assert refusals == ()

    def test_a_single_word_inside_its_own_task_is_enough_to_refuse(self) -> None:
        builder = _healthy(X86_64Arch())
        _copy_mm_pair_to(builder, _DECOY)
        va = builder.task_va(4)
        builder.reads.put(va + _DECOY + 8, va + 0x10)
        assert not _mm_points_outside_own_task(_ring(builder), _DECOY)

    def test_the_evidence_names_the_pid1_and_self_pointer_witnesses(self) -> None:
        claims, _ = _healthy(X86_64Arch()).solve(*_FULL)
        evidence = claims["task_struct.mm"].evidence[0]
        assert "non-NULL on pid1 with active_mm == mm" in evidence
        assert "no word inside its own task_struct" in evidence
        assert "pgd" not in evidence


class TestMmPgdShape:
    """D2: with ``mm_struct.pgd`` anchored, every pointee's ``pgd`` must look like a page table."""

    def test_well_formed_pointees_pin_and_are_witnessed(self) -> None:
        builder = _healthy(X86_64Arch())
        _lay_mm_structs(builder)
        anchors = _pgd_anchors(builder)
        claims, refusals = recover_population_layout(
            reads=builder.reads, arch=builder.arch, symbols=builder.symbols, anchors=anchors
        )
        by_name = {c.describe(): c for c in claims}
        assert refusals == ()
        assert by_name["task_struct.mm"].offset == builder.layout.mm
        ring = _ring(builder, anchors)
        total = len({ring.ptr(task, builder.layout.mm) for task in ring.tasks} - {0})
        assert total == 12
        assert (
            by_name["task_struct.mm"]
            .evidence[0]
            .endswith(f"; pgd page-aligned, readable kernel VA on {total}/{total} mm_structs")
        )

    def test_misaligned_pgds_beyond_tolerance_refuse_the_slot(self) -> None:
        builder = _healthy(X86_64Arch())
        _lay_mm_structs(builder, misaligned=(1, 4))
        anchors = _pgd_anchors(builder)
        ring = _ring(builder, anchors)
        assert ring.tolerance == 1
        assert not _mm_pgd_shape_holds(ring, builder.reads, _PGD_OFF, builder.layout.mm)
        claims, refusals = recover_population_layout(
            reads=builder.reads, arch=builder.arch, symbols=builder.symbols, anchors=anchors
        )
        assert "task_struct.mm" not in {c.describe() for c in claims}
        assert POPULATION_NO_SURVIVOR_WARNING.format("mm", 35) in refusals

    def test_one_misaligned_pgd_is_within_tolerance(self) -> None:
        builder = _healthy(X86_64Arch())
        _lay_mm_structs(builder, misaligned=(4,))
        ring = _ring(builder, _pgd_anchors(builder))
        assert _mm_pgd_shape_holds(ring, builder.reads, _PGD_OFF, builder.layout.mm)

    def test_an_unreadable_pgd_page_is_not_well_formed(self) -> None:
        builder = _healthy(X86_64Arch())
        _lay_mm_structs(builder)
        pgd = builder.reads.ptr(builder.mm_va(4) + _PGD_OFF)
        assert pgd is not None
        del builder.reads.segments[pgd]
        well_formed, total = _mm_pgd_shape(
            _ring(builder), builder.reads, _PGD_OFF, builder.layout.mm
        )
        assert (well_formed, total) == (total - 1, total)

    def test_a_null_pgd_is_not_well_formed(self) -> None:
        builder = _healthy(X86_64Arch())
        _lay_mm_structs(builder)
        builder.reads.put(builder.mm_va(4) + _PGD_OFF, 0)
        well_formed, total = _mm_pgd_shape(
            _ring(builder), builder.reads, _PGD_OFF, builder.layout.mm
        )
        assert well_formed == total - 1

    def test_without_the_anchor_the_check_is_vacuous(self) -> None:
        builder = _healthy(X86_64Arch())
        ring = _ring(builder)
        assert _mm_pgd_shape_holds(ring, builder.reads, None, builder.layout.mm)


class TestTaggedPointers:
    def test_pac_tagged_pointers_match_the_canonical_ring_on_aarch64(self) -> None:
        builder = _healthy(AArch64Arch(), tag=_PAC_TAG)
        assert builder.reads.word(builder.symbols["kthreadd_task"]) == 0x3AFF_8000_1000_4000
        claims, refusals = builder.solve(*_FULL)
        assert refusals == ()
        _expect_pins(claims, builder.layout)
        assert claims["task_struct.group_leader"].tier is LayoutTier.EXACT

    def test_null_never_goes_through_the_mask(self) -> None:
        assert _canonical(AArch64Arch(), 0) == 0
        assert _canonical(AArch64Arch(), None) == 0
        assert _canonical(AArch64Arch(), 0x3AFF_8000_1000_0000) == 0xFFFF_8000_1000_0000


class TestCredRule:
    def test_mostly_root_creds_do_not_let_the_shifted_octet_survive(self) -> None:
        builder = _RingBuilder(X86_64Arch())
        for spec in builder.specs[:-1]:
            spec.cred = 0
        builder.build()
        claims, refusals = builder.solve(*_FULL)
        assert refusals == ()
        assert claims["cred.uid"].offset == builder.layout.cred_uid
        assert claims["cred.uid"].witnesses == 2

    def test_one_setuid_root_cred_among_few_non_root_creds_is_tolerated(self) -> None:
        """A task inside ``sudo`` holds uid 1000 with euid/suid/fsuid 0 -- a legitimate cred
        whose octet is inconsistent. Three non-root creds with one such must still pin."""
        builder = _healthy(X86_64Arch())
        setuid = builder.cred_va(3)
        builder.reads.map(setuid, _CRED_STRIDE)
        builder.reads.put(setuid, 7, 4)
        builder.reads.put(setuid + builder.layout.cred_uid, 1000, 4)
        for member in ("real_cred", "cred"):
            builder.reads.put(builder.task_va(4) + getattr(builder.layout, member), setuid)
        claims, refusals = builder.solve(*_FULL)
        assert refusals == ()
        assert claims["cred.uid"].offset == builder.layout.cred_uid
        assert "self-consistent on 3/4 creds, 3 distinct uids" in claims["cred.uid"].evidence[0]

    def test_consistency_floor_forgives_one_and_never_all(self) -> None:
        assert [_consistency_floor(n) for n in (1, 2, 9, 10, 20, 101)] == [1, 1, 8, 9, 18, 91]

    def test_a_longer_consistent_run_leaves_several_slots_and_refuses(self) -> None:
        builder = _healthy(X86_64Arch())
        _extend_octets(builder, words=10)
        claims, refusals = builder.solve(*_FULL)
        assert not any(name.startswith("cred.") for name in claims)
        assert refusals == (POPULATION_AMBIGUOUS_WARNING.format("cred.uid", 2, "0x4, 0xc"),)

    def test_the_anchored_cred_user_bounds_the_octet_from_the_right(self) -> None:
        builder = _healthy(X86_64Arch(), layout=Layout(cred_uid=8))
        _extend_octets(builder, words=10)
        anchors = {**builder.layout.anchors(*_FULL), ("cred", "user"): 0x28}
        found, refusals = recover_population_layout(
            reads=builder.reads, arch=builder.arch, symbols=builder.symbols, anchors=anchors
        )
        claims = {c.describe(): c for c in found}
        assert refusals == ()
        assert claims["cred.uid"].offset == 8
        assert claims["cred.uid"].evidence[0].endswith("tasks, octet ends by cred.user+0x28)")

    def test_octet_consistency(self) -> None:
        assert _octet_consistent((1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000))
        assert _octet_consistent((1000, 33, 1000, 33, 1000, 33, 1000, 33))
        assert not _octet_consistent((1000, 33, 0, 33, 1000, 33, 1000, 33))
        assert not _octet_consistent((1 << 31, 0, 1 << 31, 0, 1 << 31, 0, 1 << 31, 0))


class TestHelpers:
    def test_follow_closes_on_the_head_and_refuses_a_foreign_cycle(self) -> None:
        reads = FakeReads()
        reads.put(0x1000, 0x2000)
        reads.put(0x2000, 0x3000)
        reads.put(0x3000, 0x1000)
        assert _follow(reads, X86_64Arch(), 0x1000, 0) == (0x1000, 0x2000, 0x3000)
        reads.put(0x3000, 0x2000)
        assert _follow(reads, X86_64Arch(), 0x1000, 0) is None
        reads.put(0x3000, 0)
        assert _follow(reads, X86_64Arch(), 0x1000, 0) is None

    def test_ring_nodes_by_prev_come_back_in_next_order(self) -> None:
        reads = FakeReads()
        reads.put_words(0x1000, 0, 0x3000)
        reads.put_words(0x2000, 0, 0x1000)
        reads.put_words(0x3000, 0, 0x2000)
        assert _ring_nodes(reads, X86_64Arch(), 0x1000) == (0x1000, 0x2000, 0x3000)

    def test_anchor_widths_and_sample_limit(self) -> None:
        widths = _anchor_widths(Layout().anchors("mm"), X86_64Arch())
        assert widths == {0x3A0: 16, 0x5F0: 16, 0x400: 8}
        assert _sample_limit(widths, None) == 0x600 + 0x1000
        assert _sample_limit(widths, 0x800) == 0x800
        assert _sample_limit(widths, 0x400) == 0x600
        assert _anchor_widths({("mm_struct", "pgd"): 0x40}, X86_64Arch()) == {}

    def test_decide_records_the_right_refusal(self) -> None:
        refusals: list[str] = []

        class _Stub:
            tasks = (None,) * 20

        assert _decide("pid", (0x10,), _Stub(), refusals) == 0x10  # type: ignore[arg-type]
        assert _decide("pid", (), _Stub(), refusals) is None  # type: ignore[arg-type]
        assert _decide("pid", (0x10, 0x20), _Stub(), refusals) is None  # type: ignore[arg-type]
        assert refusals == [
            POPULATION_NO_SURVIVOR_WARNING.format("pid", 20),
            POPULATION_AMBIGUOUS_WARNING.format("pid", 2, "0x10, 0x20"),
        ]

    def test_follow_gives_up_past_max_tasks(self, monkeypatch: pytest.MonkeyPatch) -> None:
        reads = FakeReads()
        for node, nxt in ((0x1000, 0x2000), (0x2000, 0x3000), (0x3000, 0x4000), (0x4000, 0x1000)):
            reads.put(node, nxt)
        assert _follow(reads, X86_64Arch(), 0x1000, 0) == (0x1000, 0x2000, 0x3000, 0x4000)
        monkeypatch.setattr(population, "MAX_TASKS", 3)
        assert _follow(reads, X86_64Arch(), 0x1000, 0) is None

    def test_an_init_task_whose_bytes_do_not_read_in_full_breaks_the_ring(self) -> None:
        builder = _healthy(X86_64Arch())
        init = builder.task_va(0)
        builder.reads.segments[init] = builder.reads.segments[init][:0x1000]
        assert builder.solve(*_FULL) == ({}, (POPULATION_RING_BROKEN_WARNING,))


class TestRingWindow:
    """`_Ring.free`, `_Ring.slots` and the by-VA index."""

    def test_free_refuses_the_window_edges_and_claimed_bytes(self) -> None:
        builder = _healthy(X86_64Arch())
        ring = _ring(builder)
        tasks = builder.layout.tasks
        assert ring.free(tasks - 8, 8) and not ring.free(tasks - 8, 16)
        assert not ring.free(tasks + 8, 8) and ring.free(tasks + 16, 8)
        assert not ring.free(-4, 4)
        assert ring.free(ring.limit - 4, 4) and not ring.free(ring.limit - 4, 8)

    def test_slots_are_width_aligned_and_fit_the_claim_span(self) -> None:
        builder = _healthy(X86_64Arch())
        ring = _ring(builder)
        eight = set(ring.slots(8))
        pairs = set(ring.slots(8, 16))
        assert all(o % 8 == 0 for o in eight) and pairs < eight
        assert ring.limit - 8 in eight and ring.limit - 8 not in pairs
        assert builder.layout.tasks not in eight and builder.layout.tasks - 8 not in pairs
        assert set(ring.slots(4, 8)) == {o for o in range(0, ring.limit, 4) if ring.free(o, 8)}

    def test_claiming_narrows_the_slots_and_keeps_the_index(self) -> None:
        builder = _healthy(X86_64Arch())
        ring = _ring(builder)
        narrowed = ring.claim(0x100, 16)
        assert 0x100 in set(ring.slots(8)) and 0x100 not in set(narrowed.slots(8))
        assert narrowed.by_va is ring.by_va
        assert narrowed.u32(ring.pid1, builder.layout.pid) == 1

    def test_by_va_indexes_every_sampled_task(self) -> None:
        builder = _healthy(X86_64Arch())
        ring = _ring(builder)
        assert len(ring.by_va) == len(ring.tasks)
        assert ring.by_va[builder.task_va(3)] is ring.tasks[3]
        assert ring.by_va.get(builder.task_va(3) + 8) is None


class TestPidRule:
    """The rejection halves of `_pid_population_holds`."""

    def test_the_healthy_ring_holds_with_and_without_group_leader(self) -> None:
        builder = _healthy(X86_64Arch())
        ring = _ring(builder)
        assert _pid_population_holds(ring, builder.layout.pid, None)
        assert _pid_population_holds(ring, builder.layout.pid, builder.layout.group_leader)

    def test_a_duplicate_pid_refuses(self) -> None:
        builder = _healthy(X86_64Arch())
        builder.reads.put(builder.task_va(5) + builder.layout.pid, 4, 4)
        assert not _pid_population_holds(_ring(builder), builder.layout.pid, None)

    def test_a_pid_at_the_limit_refuses(self) -> None:
        builder = _healthy(X86_64Arch())
        builder.reads.put(builder.task_va(5) + builder.layout.pid, PID_MAX_LIMIT, 4)
        builder.reads.put(builder.task_va(5) + builder.layout.pid + 4, PID_MAX_LIMIT, 4)
        assert not _pid_population_holds(_ring(builder), builder.layout.pid, None)

    def test_a_tgid_that_is_no_pid_refuses(self) -> None:
        builder = _healthy(X86_64Arch())
        builder.reads.put(builder.task_va(5) + builder.layout.pid + 4, 999_999, 4)
        assert not _pid_population_holds(_ring(builder), builder.layout.pid, None)


class TestMmPopulation:
    """The rejection halves of `_mm_population_holds`."""

    def test_the_healthy_pair_holds(self) -> None:
        builder = _healthy(X86_64Arch())
        assert _mm_population_holds(_ring(builder), builder.layout.mm)

    def test_one_shared_mm_is_too_few(self) -> None:
        builder = _healthy(X86_64Arch())
        for index, spec in enumerate(builder.specs):
            mm = 0 if spec.kthread else builder.mm_va(1)
            builder.reads.put_words(builder.task_va(index) + _DECOY, mm, mm)
        assert not _mm_population_holds(_ring(builder), _DECOY)

    def test_a_user_space_mm_refuses(self) -> None:
        builder = _healthy(X86_64Arch())
        _copy_mm_pair_to(builder, _DECOY)
        builder.reads.put_words(builder.task_va(4) + _DECOY, 0x1000, 0x1000)
        assert not _mm_population_holds(_ring(builder), _DECOY)

    def test_a_kthread_borrowing_a_user_space_word_refuses(self) -> None:
        builder = _healthy(X86_64Arch())
        _copy_mm_pair_to(builder, _DECOY)
        builder.reads.put(builder.task_va(2) + _DECOY + 8, 0x1000)
        assert not _mm_population_holds(_ring(builder), _DECOY)

    def test_active_mm_mismatches_beyond_tolerance_refuse(self) -> None:
        builder = _healthy(X86_64Arch())
        _copy_mm_pair_to(builder, _DECOY)
        builder.reads.put(builder.task_va(4) + _DECOY + 8, builder.mm_va(2))
        assert _mm_population_holds(_ring(builder), _DECOY)
        builder.reads.put(builder.task_va(7) + _DECOY + 8, builder.mm_va(2))
        assert not _mm_population_holds(_ring(builder), _DECOY)


class TestPgdShapeReuse:
    """The sweep's measured shape is kept for the evidence line, not re-read."""

    def test_shape_holds_records_the_measured_shape_when_asked(self) -> None:
        builder = _healthy(X86_64Arch())
        _lay_mm_structs(builder, misaligned=(4,))
        ring = _ring(builder, _pgd_anchors(builder))
        shapes: dict[int, tuple[int, int]] = {}
        assert _mm_pgd_shape_holds(ring, builder.reads, _PGD_OFF, builder.layout.mm, shapes)
        assert shapes == {builder.layout.mm: (11, 12)}
        assert _mm_pgd_shape_holds(ring, builder.reads, None, _DECOY, shapes)
        assert _DECOY not in shapes

    def test_alignment_is_judged_against_the_page_size(self) -> None:
        builder = _healthy(X86_64Arch())
        _lay_mm_structs(builder)
        ring = _ring(builder, _pgd_anchors(builder))
        pgd = builder.reads.ptr(builder.mm_va(4) + _PGD_OFF)
        assert pgd is not None
        builder.reads.put(builder.mm_va(4) + _PGD_OFF, pgd + builder.arch.page_size // 2)
        assert _mm_pgd_shape(ring, builder.reads, _PGD_OFF, builder.layout.mm) == (11, 12)
        builder.reads.put(builder.mm_va(4) + _PGD_OFF, pgd + builder.arch.page_size)
        assert _mm_pgd_shape(ring, builder.reads, _PGD_OFF, builder.layout.mm) == (12, 12)

    def test_pgd_note_is_empty_without_a_shape(self) -> None:
        assert _pgd_note(None) == ""
        assert _pgd_note((11, 12)) == "; pgd page-aligned, readable kernel VA on 11/12 mm_structs"


class TestFlagsSweep:
    """`_FlagsSweep` gathers the per-task facts once and memoises the pointer-word check."""

    def test_over_reads_the_kthread_and_worker_facts_in_ring_order(self) -> None:
        builder = _healthy(X86_64Arch())
        sweep = _FlagsSweep.over(_ring(builder), builder.layout.mm)
        assert sweep.mm_null == tuple(spec.kthread for spec in builder.specs)
        assert sweep.named_worker == tuple(
            spec.comm.startswith(b"kworker/") for spec in builder.specs
        )
        assert any(sweep.named_worker) and not all(sweep.mm_null)

    def test_inside_a_pointer_is_computed_once_per_aligned_word(self) -> None:
        builder = _healthy(X86_64Arch())
        ring = _ring(builder)
        sweep = _FlagsSweep.over(ring, builder.layout.mm)
        leader, flags = builder.layout.group_leader, builder.layout.flags
        assert sweep.inside_a_pointer(leader) and sweep.inside_a_pointer(leader + 4)
        assert not sweep.inside_a_pointer(flags)
        assert sweep.pointer_words == {leader: True, flags - flags % 8: False}
        assert sweep.inside_a_pointer(leader + 4) == _inside_a_pointer(ring, leader + 4)


class TestCredUnreadable:
    def test_an_unreadable_init_cred_withholds_cred_uid_only(self) -> None:
        builder = _healthy(X86_64Arch())
        del builder.reads.segments[builder.cred_va(0)]
        claims, refusals = builder.solve(*_FULL)
        assert not any(name.startswith("cred.") for name in claims)
        assert refusals == (POPULATION_CRED_UNREADABLE_WARNING,)
        assert claims["task_struct.pid"].offset == builder.layout.pid


class TestKthreaddByComm:
    """Without ``kthreadd_task`` the ring names kthreadd by the one comm that reads it."""

    def _unnamed(self, builder: _RingBuilder) -> dict[str, int]:
        return {k: v for k, v in builder.symbols.items() if k != "kthreadd_task"}

    def _rename(self, builder: _RingBuilder, index: int, comm: bytes) -> None:
        at = builder.task_va(index) + builder.layout.comm
        builder.reads.put_bytes(at, comm.ljust(16, b"\x00"))

    def test_the_one_task_reading_kthreadd_is_kthreadd(self) -> None:
        builder = _healthy(X86_64Arch())
        ring = _build_ring(
            builder.reads,
            builder.arch,
            self._unnamed(builder),
            builder.layout.anchors(*_FULL),
            None,
        )
        assert isinstance(ring, _Ring) and ring.kthreadd.va == builder.task_va(2)

    def test_the_rules_run_as_with_kthreadd_task(self) -> None:
        builder = _healthy(X86_64Arch())
        anchors = builder.layout.anchors(*_FULL)
        named = recover_population_layout(
            reads=builder.reads, arch=builder.arch, symbols=builder.symbols, anchors=anchors
        )
        unnamed = recover_population_layout(
            reads=builder.reads, arch=builder.arch, symbols=self._unnamed(builder), anchors=anchors
        )
        assert unnamed == named and named[1] == ()

    def test_two_tasks_reading_kthreadd_are_refused(self) -> None:
        builder = _healthy(X86_64Arch())
        self._rename(builder, 5, b"kthreadd")
        _, refusals = recover_population_layout(
            reads=builder.reads,
            arch=builder.arch,
            symbols=self._unnamed(builder),
            anchors=builder.layout.anchors(),
        )
        assert refusals == (POPULATION_KTHREADD_COMM_WARNING.format(2),)

    def test_no_task_reading_kthreadd_keeps_the_missing_symbol_refusal(self) -> None:
        builder = _healthy(X86_64Arch())
        self._rename(builder, 2, b"kworker/u")
        _, refusals = recover_population_layout(
            reads=builder.reads,
            arch=builder.arch,
            symbols=self._unnamed(builder),
            anchors=builder.layout.anchors(),
        )
        assert refusals == (POPULATION_MISSING_SYMBOL_WARNING.format("kthreadd_task"),)


class TestRingStrideSize:
    def test_the_size_is_the_least_consecutive_task_distance(self) -> None:
        builder = _healthy(X86_64Arch())
        ring = _ring(builder)
        vas = sorted({task.va for task in ring.tasks})
        (claim,) = _ring_stride_claims(ring, None)
        assert claim.width == min(b - a for a, b in zip(vas, vas[1:], strict=False))
        assert (claim.tier, claim.member, claim.offset) == (LayoutTier.POPULATION, None, None)
        assert claim.witnesses == len(vas)

    def test_a_single_task_gives_no_size(self) -> None:
        ring = _ring(_healthy(X86_64Arch()))
        one = replace(ring, tasks=ring.tasks[:1])
        assert _ring_stride_claims(one, None) == ()

    def test_a_bound_suppresses_the_stride(self) -> None:
        assert _ring_stride_claims(_ring(_healthy(X86_64Arch())), 0x4000) == ()

    def test_it_is_emitted_only_when_the_anchors_gave_no_bound(self) -> None:
        builder = _healthy(X86_64Arch())
        claims, _ = builder.solve(*_FULL)
        bound = claims["sizeof(task_struct)"]
        assert bound.tier is LayoutTier.POPULATION and bound.source == SOURCE
        assert bound.evidence[0].startswith(ALLOCATION_STRIDE_EVIDENCE)
        assert "sizeof(task_struct)" not in builder.solve(*_FULL, task_struct_bound=0x4000)[0]


class TestPopulationPins:
    """`POPULATION_PINS` matches what the explicit ``_pin_*`` chain does."""

    def _recorded(
        self, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> list[tuple[str, tuple[LayoutClaim, ...]]]:
        calls: list[tuple[str, tuple[LayoutClaim, ...]]] = []
        for spec in POPULATION_PINS:
            pin = getattr(population, f"_pin_{spec.rule}")

            def recording(*args: object, _rule: str = spec.rule, _pin: Any = pin) -> Any:
                claims = _pin(*args)
                calls.append((_rule, claims))
                return claims

            monkeypatch.setattr(population, f"_pin_{spec.rule}", recording)
        _healthy(arch).solve(*_FULL)
        return calls

    @pytest.mark.parametrize("arch", ARCHES, ids=[a.name for a in ARCHES])
    def test_every_claim_a_pin_emits_is_a_declared_field(
        self, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        declared = {spec.rule: set(spec.fields) for spec in POPULATION_PINS}
        for rule, claims in self._recorded(arch, monkeypatch):
            assert claims, rule
            assert {(c.struct, c.member) for c in claims} <= declared[rule], rule

    def test_the_chain_calls_pins_in_declared_order_after_their_dependencies(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        called = [rule for rule, _ in self._recorded(X86_64Arch(), monkeypatch)]
        assert called == [spec.rule for spec in POPULATION_PINS]
        for spec in POPULATION_PINS:
            assert all(called.index(dep) < called.index(spec.rule) for dep in spec.depends_on)
