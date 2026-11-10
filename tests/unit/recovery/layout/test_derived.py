"""`derived`: ``init_cred`` and kthreadd read out of a synthetic ``init_task``.

The builder lays ``init_task`` out the way the four measured beds hold it: an
idle comm, a live ``tasks`` ring init_task -> pid 1 -> kthreadd on slab, a
live ``children`` list whose two hops land on a task that is not kthreadd,
self-pointing list heads, the ``(real_cred, cred)`` pair at ``init_cred``
(first word 4, a counter) and the ``thread_node`` decoy pair at
``init_signals.thread_head`` (first word a pointer back into ``init_task``).
Every test asserts against the addresses the builder used.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.data_refs import no_decoder
from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.recovery.layout.anchors import Window, instance_window
from pakunoda.recovery.layout.derived import (
    DERIVED_RULES,
    INIT_CRED_PREFIX,
    INIT_FILES_PREFIX,
    INIT_MM_NO_DTB_REFUSAL,
    INIT_MM_NO_TEXT_REFUSAL,
    INIT_MM_PREFIX,
    KTHREADD_PREFIX,
    PRE_CRED_HINT,
    UNREADABLE_HINT,
    Derivation,
    DerivedInstances,
    DerivedRule,
    _base_candidates,
    _body_starts,
    _comm_pinned,
    _counter_word,
    _data_span,
    _equal_in_image_pairs,
    _fdtab_offset,
    _found_tail,
    _live_list_offsets,
    _pgd_hits,
    _placed_words,
    _read_span,
    _word_hits,
    derive_init_cred,
    derive_init_files,
    derive_init_mm,
    derive_instances,
    derive_kthreadd,
    init_mm_pgd_shaped_words,
)
from tests.unit.recovery.synthetic_swept import FakeReads, body, ref

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.arch.data_refs import DecodedFunction
    from pakunoda.recovery.layout.derived import DerivationArch

#: ``init_task`` slots (pointer-sized words) the builder fills.
SLOTS = {
    "stack": 1,
    "tasks": 2,
    "children": 5,
    "sibling": 7,
    "spare_list": 9,
    "real_cred": 11,
    "cred": 12,
    "thread_node": 16,
    "files": 20,
    "comm": 24,
}
#: ``files_struct`` slots in the synthetic ``init_files``: ``fdt`` then ``fdtab``.
FILES_FDT, FILES_FD_ARRAY = 2, 10
WINDOW_WORDS = 64


@dataclass
class FakeImage(FakeReads):
    """`FakeReads` with the image window and placement `ImageSpan` asks for.

    `phys` places every VA inside the window (at its offset from the start);
    ``raw_calls`` counts `raw` reads for the tests that pin how often one is made.
    """

    window: tuple[int, int] = (0, (1 << 64) - 1)
    raw_calls: list[tuple[int, int]] = field(default_factory=list)

    def phys(self, va: int, /) -> int | None:
        return va - self.window[0] if self.window[0] <= va <= self.window[1] else None

    def raw(self, va: int, length: int, /) -> bytes | None:
        self.raw_calls.append((va, length))
        return super().raw(va, length)


@dataclass(frozen=True)
class Frame:
    image: int
    slab: int
    arch: DerivationArch


X86_64 = Frame(0xFFFF_FFFF_8100_0000, 0xFFFF_8880_1000_0000, X86_64Arch())
X86_32 = Frame(0xC100_0000, 0xD000_0000, X86_32Arch())


@dataclass
class World:
    frame: Frame
    reads: FakeImage
    symbols: dict[str, int] = field(default_factory=dict)
    init_cred: int = 0
    init_files: int = 0
    pid1: int = 0
    kthreadd: int = 0

    @property
    def size(self) -> int:
        return self.reads.word_bytes

    @property
    def init_task(self) -> int:
        return self.symbols["init_task"]

    def slot(self, name: str) -> int:
        return SLOTS[name] * self.size

    def at(self, name: str) -> int:
        return self.init_task + self.slot(name)

    def window(self) -> Window:
        return instance_window(
            self.reads, self.frame.arch, self.symbols, "init_task", "task_struct", self.init_task
        )

    def placed(self) -> frozenset[int]:
        return _placed_words(self.window(), self.reads)


def build_world(frame: Frame = X86_64) -> World:
    size = frame.arch.pointer_size
    task = frame.image + 0x130_0000
    image_window = (frame.image, frame.image + 0x200_0000 - 1)
    world = World(frame, FakeImage(word_bytes=size, window=image_window))
    world.symbols = {
        "_text": frame.image,
        "init_task": task,
        "init_signals": task + WINDOW_WORDS * size,
        "_end": task + 4 * WINDOW_WORDS * size,
    }
    world.init_cred = task + 2 * WINDOW_WORDS * size
    world.init_files = task + 3 * WINDOW_WORDS * size
    world.reads.map(task, WINDOW_WORDS * size)
    _statics(world)
    _files(world)
    _ring(world)
    return world


def _statics(world: World) -> None:
    reads, size, signals = world.reads, world.size, world.symbols["init_signals"]
    reads.put(world.at("stack"), world.frame.image + 0x110_0000)
    for name in ("sibling", "spare_list"):
        reads.put_words(world.at(name), world.at(name), world.at(name))
    reads.put_words(world.at("real_cred"), world.init_cred, world.init_cred)
    reads.map(world.init_cred, 8 * size)
    reads.put(world.init_cred, 4)
    reads.put_words(world.at("thread_node"), signals + 2 * size, signals + 2 * size)
    reads.map(signals, 8 * size)
    reads.put_words(signals + 2 * size, world.at("thread_node"), world.at("thread_node"))
    reads.put_bytes(world.at("comm"), b"swapper/0\x00")


def _files(world: World, max_fds: int | None = None, files: int | None = None) -> None:
    """A ``files_struct`` at *files*: ``fdt -> fdtab``, ``max_fds``, ``fd -> fd_array``."""
    reads, size = world.reads, world.size
    base = world.init_files if files is None else files
    fdt = base + FILES_FDT * size
    reads.map(base, 16 * size)
    reads.put_words(fdt, fdt + size)
    reads.put(fdt + size, 8 * size if max_fds is None else max_fds, 4)
    reads.put(fdt + 2 * size, base + FILES_FD_ARRAY * size)
    if files is None:
        reads.put(world.at("files"), base)


def _ring(world: World) -> None:
    """``tasks``: init_task -> pid 1 -> kthreadd -> init_task; ``children``: pid 1, kthreadd."""
    reads, size = world.reads, world.size
    world.pid1, world.kthreadd = world.frame.slab + 0x1_0000, world.frame.slab + 0x2_0000
    for node, comm in ((world.pid1, b"systemd\x00"), (world.kthreadd, b"kthreadd\x00")):
        reads.map(node, WINDOW_WORDS * size)
        reads.put_bytes(node + world.slot("comm"), comm)
    _link(world, "tasks", "tasks")
    _link(world, "children", "sibling")


def _link(world: World, head: str, member: str) -> None:
    reads, off = world.reads, world.slot(member)
    first, second = world.pid1 + off, world.kthreadd + off
    reads.put_words(world.at(head), first, second)
    reads.put_words(first, second, world.at(head))
    reads.put_words(second, world.at(head), first)


def _cred(world: World) -> Derivation | str:
    return derive_init_cred(
        world.window(), arch=world.frame.arch, placed=world.placed(), reads=world.reads
    )


def _kthreadd(world: World) -> Derivation | str:
    return derive_kthreadd(
        world.window(), arch=world.frame.arch, reads=world.reads, placed=world.placed()
    )


def _files_rule(world: World) -> Derivation | str:
    return derive_init_files(
        world.window(), arch=world.frame.arch, reads=world.reads, placed=world.placed()
    )


def _derive(world: World, symbols: dict[str, int] | None = None) -> DerivedInstances:
    return derive_instances(
        reads=world.reads,
        arch=world.frame.arch,
        symbols=world.symbols if symbols is None else symbols,
        image=world.reads,
        dtb_va=None,
    )


# -- shared helpers ----------------------------------------------------------


def test_found_tail_counts_names_and_considers() -> None:
    assert _found_tail(["+0x58", "+0x90"], 3) == "2 (+0x58, +0x90) of 3"
    assert _found_tail([], 0) == "0 (none) of 0"


def test_placed_words_are_the_window_values_the_image_places() -> None:
    world = build_world()
    placed = world.placed()
    assert world.init_cred in placed and world.init_files in placed
    assert world.pid1 + world.slot("tasks") not in placed  # slab
    assert all(world.reads.phys(value) is not None for value in placed)


# -- comm --------------------------------------------------------------------


def test_comm_pinned_is_the_unique_idle_spelling() -> None:
    world = build_world()
    assert _comm_pinned(world.window()) == (world.slot("comm"), (world.slot("comm"),))


def test_comm_pinned_none_when_absent_or_repeated() -> None:
    world = build_world()
    second = world.slot("comm") + 20 * world.size
    world.reads.put_bytes(world.at("comm") + 20 * world.size, b"swapper\x00")
    assert _comm_pinned(world.window()) == (None, (world.slot("comm"), second))
    world.reads.put_bytes(world.at("comm"), b"init\x00\x00\x00\x00\x00\x00")
    world.reads.put_bytes(world.at("comm") + 20 * world.size, b"\x00" * 8)
    assert _comm_pinned(world.window()) == (None, ())


# -- rule C: init_cred -------------------------------------------------------


def test_equal_in_image_pairs_are_cred_and_thread_node() -> None:
    world = build_world()
    pairs = _equal_in_image_pairs(world.window(), world.frame.arch, world.placed())
    signals = world.symbols["init_signals"]
    assert pairs == (
        (world.slot("real_cred"), world.init_cred),
        (world.slot("thread_node"), signals + 2 * world.size),
    )


def test_counter_word_rejects_pointers_and_unreadable() -> None:
    world, arch = build_world(), X86_64.arch
    assert _counter_word(world.reads, arch, world.init_cred) == 4
    assert _counter_word(world.reads, arch, world.symbols["init_signals"] + 16) is None
    assert _counter_word(world.reads, arch, world.frame.slab + 0x9_0000) is None


@pytest.mark.parametrize("frame", [X86_64, X86_32])
def test_init_cred_is_the_counter_pair(frame: Frame) -> None:
    world = build_world(frame)
    result = _cred(world)
    assert isinstance(result, Derivation)
    assert (result.name, result.address) == ("init_cred", world.init_cred)


def test_init_cred_evidence_is_stable() -> None:
    result = _cred(build_world())
    assert isinstance(result, Derivation)
    assert result.evidence == (
        "init_task+0x58/+0x60 == 0xffffffff82300400 (adjacent equal in-image pointers "
        "below comm at +0xc0; pointee word 0 = 4, a counter)"
    )


def _cred_like(world: World, slot: int) -> None:
    """Another adjacent equal pair at *slot*, pointing at an in-image counter."""
    other = world.symbols["_end"] - 8 * world.size
    world.reads.map(other, 4 * world.size)
    world.reads.put(other, 1)
    world.reads.put_words(world.init_task + slot * world.size, other, other)


def test_second_cred_like_pair_below_comm_is_refused_naming_two() -> None:
    world = build_world()
    _cred_like(world, 18)
    result = _cred(world)
    assert isinstance(result, str)
    assert result.startswith(
        INIT_CRED_PREFIX + " expected 1 adjacent equal in-image pointer "
        "pair in init_task below comm at +0xc0"
    )
    assert "found 2 (+0x58, +0x90) of 3 pair(s) (+0x58, +0x80, +0x90)" in result


def test_cred_like_pair_past_comm_is_ignored() -> None:
    world = build_world()
    _cred_like(world, 30)
    result = _cred(world)
    assert isinstance(result, Derivation) and result.address == world.init_cred


def test_init_cred_refused_when_comm_is_not_pinned() -> None:
    world = build_world()
    world.reads.put_bytes(world.at("comm"), b"init\x00\x00\x00\x00\x00\x00")
    assert _cred(world) == (
        INIT_CRED_PREFIX + " init_task's comm is not pinned (found 0 idle comm hit(s): none), "
        "so the real_cred/cred pair, declared just before comm, has no upper bound"
    )


def test_pre_cred_kernel_has_no_pair_and_says_so() -> None:
    world = build_world()
    world.reads.put_words(world.at("real_cred"), 0, 0)
    world.reads.put_words(world.at("thread_node"), 0, 0)
    result = _cred(world)
    assert isinstance(result, str)
    assert result.endswith("found 0 (none) of 0 pair(s) (none)" + PRE_CRED_HINT)


# -- rule D: kthreadd --------------------------------------------------------


def test_live_list_offsets_are_tasks_and_children() -> None:
    world = build_world()
    offsets = _live_list_offsets(world.window(), world.frame.arch, world.placed())
    assert offsets == (world.slot("tasks"), world.slot("children"))


@pytest.mark.parametrize("frame", [X86_64, X86_32])
def test_kthreadd_is_the_third_node_of_tasks(frame: Frame) -> None:
    world = build_world(frame)
    result = _kthreadd(world)
    assert isinstance(result, Derivation)
    assert (result.name, result.address) == ("kthreadd", world.kthreadd)


def test_kthreadd_evidence_is_stable() -> None:
    result = _kthreadd(build_world())
    assert isinstance(result, Derivation)
    assert result.evidence == (
        "init_task+0x10 -> 0xffff888010010010 -> 0xffff888010020010: task "
        '0xffff888010020000 reads "kthreadd" at +0xc0 and its prev == 0xffff888010010010 '
        "(1 of 2 live list_heads)"
    )


def test_kthreadd_needs_the_back_link() -> None:
    world = build_world()
    world.reads.put(world.kthreadd + world.slot("tasks") + world.size, world.init_task)
    result = _kthreadd(world)
    assert isinstance(result, str)
    assert "found 0 (none) of 2 live list_head(s)" in result
    assert UNREADABLE_HINT not in result


def test_kthreadd_reads_no_comm_when_the_back_link_fails() -> None:
    world = build_world()
    world.reads.put(world.kthreadd + world.slot("tasks") + world.size, world.init_task)
    world.reads.raw_calls.clear()
    _kthreadd(world)
    comm = world.kthreadd + world.slot("comm")
    assert [va for va, _ in world.reads.raw_calls if va == comm] == []


def test_tier_a_only_refuses_kthreadd_as_unreadable() -> None:
    world = build_world()
    for node in (world.pid1, world.kthreadd):
        del world.reads.segments[node]
    result = _kthreadd(world)
    assert isinstance(result, str)
    assert result.startswith(KTHREADD_PREFIX)
    assert result.endswith("found 0 (none) of 2 live list_head(s)" + UNREADABLE_HINT)


def test_kthreadd_refused_without_comm() -> None:
    world = build_world()
    world.reads.put_bytes(world.at("comm"), b"init\x00\x00\x00\x00\x00\x00")
    result = _kthreadd(world)
    assert isinstance(result, str)
    assert result == (
        KTHREADD_PREFIX + ' expected 1 NUL-terminated idle comm ("swapper/0", "swapper") '
        "in init_task, found 0 (none)"
    )


# -- derive_instances --------------------------------------------------------


def test_derive_instances_fills_every_task_gap() -> None:
    world = build_world()
    derived = _derive(world)
    assert derived.names == {"init_cred": world.init_cred, "init_files": world.init_files}
    assert derived.kthreadd == world.kthreadd
    assert [record.name for record in derived.records] == ["init_cred", "init_files", "kthreadd"]
    assert derived.refusals == (INIT_MM_NO_DTB_REFUSAL,)


def test_derive_instances_is_gap_only() -> None:
    world = build_world()
    symbols = {
        **world.symbols,
        "init_cred": world.init_cred,
        "kthreadd_task": 1,
        "init_files": world.init_files,
        "init_mm": 2,
    }
    derived = _derive(world, symbols)
    assert (derived.names, derived.kthreadd, derived.records, derived.refusals) == (
        {},
        None,
        (),
        (),
    )


def test_derive_instances_collects_refusals() -> None:
    world = build_world()
    for node in (world.pid1, world.kthreadd):
        del world.reads.segments[node]
    derived = _derive(world, {**world.symbols, "init_mm": 2})
    assert derived.names == {"init_cred": world.init_cred, "init_files": world.init_files}
    assert derived.kthreadd is None
    assert len(derived.refusals) == 1 and derived.refusals[0].startswith(KTHREADD_PREFIX)


def test_derive_instances_refuses_task_gaps_without_init_task() -> None:
    world = build_world()
    symbols = {k: v for k, v in world.symbols.items() if k != "init_task"}
    derived = _derive(world, {**symbols, "init_mm": 2})
    assert derived.refusals == tuple(
        f"{prefix} init_task is not in kallsyms to derive it from"
        for prefix in (INIT_CRED_PREFIX, INIT_FILES_PREFIX, KTHREADD_PREFIX)
    )
    assert (derived.names, derived.kthreadd) == ({}, None)


def test_derived_rules_run_task_rules_first_and_open_refusals_with_their_name() -> None:
    reads_task = [rule.reads_init_task for rule in DERIVED_RULES]
    assert reads_task == sorted(reads_task, reverse=True)
    assert all(rule.prefix.startswith(f"{rule.name}: ") for rule in DERIVED_RULES)


def test_derived_rule_reads_init_task_follows_its_derive_field() -> None:
    by_name = {rule.name: rule for rule in DERIVED_RULES}
    assert by_name["init_cred"].reads_init_task
    assert by_name["init_cred"].from_data is None
    assert not by_name["init_mm"].reads_init_task
    assert by_name["init_mm"].from_init_task is None


@pytest.mark.parametrize("rule", DERIVED_RULES, ids=lambda rule: rule.name)
def test_derived_rule_needs_exactly_one_derive(rule: DerivedRule) -> None:
    with pytest.raises(ValueError, match="exactly one"):
        DerivedRule(rule.rule_id, rule.name, rule.kallsyms_key, rule.prefix)
    with pytest.raises(ValueError, match="exactly one"):
        DerivedRule(
            rule.rule_id,
            rule.name,
            rule.kallsyms_key,
            rule.prefix,
            from_init_task=derive_init_cred,
            from_data=derive_init_mm,
        )


def test_derive_instances_refuses_in_registry_order() -> None:
    world = build_world()
    symbols = {k: v for k, v in world.symbols.items() if k != "init_task"}
    derived = _derive(world, symbols)
    assert [refusal.split(":")[0] for refusal in derived.refusals] == [
        rule.name for rule in DERIVED_RULES
    ]


# -- rule E': init_files -----------------------------------------------------


@pytest.mark.parametrize("frame", [X86_64, X86_32])
def test_init_files_is_the_fdt_signature(frame: Frame) -> None:
    world = build_world(frame)
    result = _files_rule(world)
    assert isinstance(result, Derivation)
    assert (result.name, result.address) == ("init_files", world.init_files)


def test_init_files_evidence_is_stable() -> None:
    result = _files_rule(build_world())
    assert isinstance(result, Derivation)
    assert result.evidence == (
        "init_task+0xa0 == 0xffffffff82300600: fdt at +0x10 points at the next word, "
        "max_fds == 64, fd interior (1 of 6 in-image pointers)"
    )


def test_fdtab_offset_finds_fdt_and_rejects_wrong_max_fds() -> None:
    world = build_world()
    world.reads.raw_calls.clear()
    assert _fdtab_offset(world.reads, X86_64.arch, world.init_files) == FILES_FDT * 8
    assert world.reads.raw_calls == [(world.init_files, 64 + 3 * 8)]
    decoy = world.symbols["_end"] - 32 * world.size
    _files(world, max_fds=32, files=decoy)
    assert _fdtab_offset(world.reads, X86_64.arch, decoy) is None


def test_init_files_decoy_with_wrong_max_fds_is_not_counted() -> None:
    world = build_world()
    decoy = world.symbols["_end"] - 32 * world.size
    _files(world, max_fds=32, files=decoy)
    world.reads.put(world.init_task + 30 * world.size, decoy)
    result = _files_rule(world)
    assert isinstance(result, Derivation) and result.address == world.init_files


def test_two_files_signatures_are_refused() -> None:
    world = build_world()
    other = world.symbols["_end"] - 32 * world.size
    _files(world, files=other)
    world.reads.put(world.init_task + 30 * world.size, other)
    result = _files_rule(world)
    assert result == (
        INIT_FILES_PREFIX + " expected 1 in-image pointer in init_task whose pointee holds the "
        "fdt -> fdtab signature (fdt == &fdtab, max_fds == BITS_PER_LONG, fd interior), "
        "found 2 (+0xa0, +0xf0) of 7 in-image pointer(s)"
    )


# -- rule F: init_mm ---------------------------------------------------------

#: Where the synthetic image keeps its text, data, page-table root and ``init_mm``.
MM_TEXT, MM_BODIES, MM_BODY = 0x1000, 16, 0x100
MM_DTB, MM_BASE, MM_PGD_WORDS, MM_END_CODE_WORDS, MM_TBOOT = 0x10_0000, 0x400, 6, 12, 0x1000


@dataclass
class FakeArch:
    """A 64-bit arch whose decoder sweep answers the references scripted per body start.

    ``swept`` records each sweep's ``(va, len(code))``.
    """

    refs: Mapping[int, tuple[int, ...]] = field(default_factory=dict)
    swept: list[tuple[int, int]] = field(default_factory=list)
    decoder: bool = True
    pointer_size: int = 8
    pointer_format: str = "<Q"
    name: str = "fake"
    required_symbol_aliases: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    init_mm_boundary_aliases: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    def mask_pointer(self, value: int) -> int:
        return value

    def is_kernel_va(self, value: int) -> bool:
        return value >= 0xFFFF_8000_0000_0000

    def sweep_data_references(self, code: bytes, va: int) -> DecodedFunction:
        self.swept.append((va, len(code)))
        if not self.decoder:
            return no_decoder(self.name)
        return body(*(ref(target) for target in self.refs.get(va, ())))


@dataclass
class MmWorld:
    image: FakeImage
    symbols: dict[str, int]
    base: int
    pgd: int


def build_mm_world(size: int = 8, image: int = X86_64.image) -> MmWorld:
    etext = image + MM_TEXT
    symbols = {
        "_stext": image,
        "_etext": etext,
        "swapper_pg_dir": image + MM_DTB,
        **{f"fn{i}": image + i * MM_BODY for i in range(MM_BODIES)},
    }
    reads = FakeImage(word_bytes=size, window=(image, image + 0x20_0000 - 1))
    reads.map(image, MM_TEXT + 0x2000)
    base = etext + MM_BASE
    world = MmWorld(reads, symbols, base, base + MM_PGD_WORDS * size)
    reads.put(base - size, image + 0x5000)  # a neighbouring static's pointer
    reads.put(base + size, 3)  # a small member ahead of pgd
    reads.put(world.pgd, image + MM_DTB)
    reads.put(base + MM_END_CODE_WORDS * size, etext)
    reads.put(etext + MM_TBOOT, image + MM_DTB)  # tboot_mm: pgd only
    return world


def _mm(world: MmWorld, arch: DerivationArch, dtb: int | None = -1) -> Derivation | str:
    return derive_init_mm(
        arch=arch,
        symbols=world.symbols,
        image=world.image,
        dtb_va=world.symbols["swapper_pg_dir"] if dtb == -1 else dtb,
    )


def _voting(world: MmWorld, best: int, second: int) -> FakeArch:
    """Bodies 0..best-1 name the base; the next *second* bodies name base + 8."""
    starts = sorted(v for k, v in world.symbols.items() if k.startswith("fn"))
    refs = dict.fromkeys(starts[:best], (world.base,))
    refs.update(dict.fromkeys(starts[best : best + second], (world.base + 8,)))
    return FakeArch(refs=refs)


def test_read_span_stops_at_the_first_unreadable_byte() -> None:
    world = build_mm_world()
    start = world.symbols["_etext"]
    assert len(_read_span(world.image, start, start + 0x10_0000)) == 0x2000


def test_word_hits_keep_only_aligned_words() -> None:
    data = b"\x00" * 3 + struct.pack("<Q", 7) + b"\x00" * 5 + struct.pack("<Q", 7)
    assert _word_hits(FakeArch(), data, 0x1000, 7) == (0x1010,)


def test_pgd_hits_drop_the_tboot_decoy() -> None:
    world = build_mm_world()
    etext = world.symbols["_etext"]
    hits, kept = _pgd_hits(
        _data_span(world.image, etext), FakeArch(), world.symbols["swapper_pg_dir"], etext
    )
    end_code = world.base + MM_END_CODE_WORDS * 8
    assert hits == (world.pgd, world.symbols["_etext"] + MM_TBOOT)
    assert kept == [(world.pgd, end_code)]


def test_pgd_shaped_words_are_the_in_image_words_before_each_end_code() -> None:
    world = build_mm_world()
    image = X86_64.image
    world.image.put(world.symbols["_etext"] + MM_TBOOT + 8, image + 0x6000)  # no _etext near
    words = init_mm_pgd_shaped_words(arch=FakeArch(), symbols=world.symbols, image=world.image)
    assert words == (image + MM_DTB, image + 0x5000)


def test_pgd_shaped_words_need_text_bounds() -> None:
    world = build_mm_world()
    del world.symbols["_etext"]
    assert init_mm_pgd_shaped_words(arch=FakeArch(), symbols=world.symbols, image=world.image) == ()


def test_base_candidates_stop_at_the_first_kernel_va() -> None:
    world = build_mm_world()
    data = _data_span(world.image, world.symbols["_etext"])
    bases = _base_candidates(data, world.image, FakeArch(), world.pgd)
    assert bases == tuple(world.pgd - k * 8 for k in range(1, MM_PGD_WORDS + 1))


def test_data_span_answers_words_only_inside_what_it_read() -> None:
    world = build_mm_world()
    etext = world.symbols["_etext"]
    data = _data_span(world.image, etext)
    assert len(data.data) == 0x2000
    assert _base_candidates(data, world.image, FakeArch(), etext + 8) == (etext,)
    assert _base_candidates(data, world.image, FakeArch(), etext) == ()


def test_body_starts_are_text_symbols_closed_by_etext() -> None:
    world = build_mm_world()
    starts = _body_starts(world.symbols, world.symbols["_stext"], world.symbols["_etext"])
    assert len(starts) == MM_BODIES + 1 and starts[-1] == world.symbols["_etext"]


def test_init_mm_by_decoder_vote() -> None:
    world = build_mm_world()
    result = _mm(world, _voting(world, 12, 2))
    assert isinstance(result, Derivation)
    assert (result.name, result.address) == ("init_mm", world.base)
    assert result.seconds is not None and result.seconds >= 0
    assert result.evidence == (
        "init_mm = 0xffffffff81001400: pgd word at +0x30 equals &swapper_pg_dir, "
        "end_code == _etext at +0x60, 12 code references to the base vs 2 to the runner-up "
        "(decoder sweep over 16 bodies)"
    )


def test_init_mm_vote_reads_the_text_once_and_sweeps_every_body_whole() -> None:
    world = build_mm_world()
    arch = _voting(world, 12, 2)
    world.image.raw_calls.clear()
    _mm(world, arch)
    stext = world.symbols["_stext"]
    assert arch.swept == [(stext + i * MM_BODY, MM_BODY) for i in range(MM_BODIES)]
    assert [call for call in world.image.raw_calls if call[0] < world.symbols["_etext"]] == [
        (stext, MM_TEXT)
    ]


@pytest.mark.parametrize(("best", "second"), [(6, 6), (7, 0), (10, 6)])
def test_init_mm_vote_without_a_clear_winner_is_refused(best: int, second: int) -> None:
    world = build_mm_world()
    result = _mm(world, _voting(world, best, second))
    assert isinstance(result, str)
    assert result.startswith(INIT_MM_PREFIX + " expected a unique base with >= 8")
    assert f"found best {best} " in result and f"vs second {second} " in result


def test_init_mm_by_immediates_without_a_decoder() -> None:
    world = build_mm_world(size=4, image=X86_32.image)
    text = world.symbols["_stext"]
    for index in range(9):
        world.image.put(text + 0x10 + index * 0x40, world.base)
    world.image.put(text + 0x800, world.base + 4)
    result = _mm(world, X86_32.arch)
    assert isinstance(result, Derivation)
    assert result.address == world.base
    assert result.evidence.endswith(
        "9 code references to the base vs 1 to the runner-up (immediate count over 4096 text bytes)"
    )


def test_init_mm_refusals_name_what_is_missing() -> None:
    world = build_mm_world()
    assert _mm(world, FakeArch(), dtb=None) == INIT_MM_NO_DTB_REFUSAL
    del world.symbols["_etext"]
    assert _mm(world, FakeArch()) == INIT_MM_NO_TEXT_REFUSAL


def test_init_mm_refused_without_an_end_code_hit() -> None:
    world = build_mm_world()
    world.image.put(world.base + MM_END_CODE_WORDS * 8, 0)
    result = _mm(world, FakeArch())
    assert isinstance(result, str)
    assert result.endswith("found 0 (none) of 2 hit(s)")


def test_init_mm_refused_when_pgd_follows_a_pointer() -> None:
    world = build_mm_world()
    world.image.put(world.pgd - 8, world.symbols["_stext"])
    assert _mm(world, FakeArch()) == (
        INIT_MM_PREFIX + f" no in-image base candidate before the pgd word at {world.pgd:#x} "
        "(the word before it is a kernel VA or unreadable)"
    )


def test_derive_instances_never_looks_the_root_up_itself() -> None:
    world = build_mm_world()
    task_names = {"init_cred": 1, "init_files": 2, "kthreadd_task": 3}
    derived = derive_instances(
        reads=world.image,
        arch=_voting(world, 12, 2),
        symbols={**world.symbols, **task_names},
        image=world.image,
        dtb_va=None,
    )
    assert "swapper_pg_dir" in world.symbols
    assert (derived.names, derived.refusals) == ({}, (INIT_MM_NO_DTB_REFUSAL,))


def test_derive_instances_derives_init_mm_and_takes_a_caller_root() -> None:
    world = build_mm_world()
    arch = _voting(world, 12, 2)
    dtb = world.symbols.pop("swapper_pg_dir")
    task_names = {"init_cred": 1, "init_files": 2, "kthreadd_task": 3}
    derived = derive_instances(
        reads=world.image,
        arch=arch,
        symbols={**world.symbols, **task_names},
        image=world.image,
        dtb_va=dtb,
    )
    assert derived.names == {"init_mm": world.base}
    assert derived.refusals == ()
