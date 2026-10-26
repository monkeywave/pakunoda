"""Tests for recovering ``module_kset``: the slot, never the kset it points at.

Volatility dereferences ``module_kset`` one level, so the profile must carry the
address of the pointer in ``.bss`` -- returning the ``struct kset`` itself would
be wrong in a way nothing downstream can detect. That property is pinned first
and explicitly, because every other test here would still pass if it broke.

The rest is about impostors. Every loaded module's ``kobject.kset`` holds the
same value as the global, and recycled ``__init`` pages put those fields inside
the scanned window, so the window is full of genuine pointers to the right
object sitting in the wrong place. Two predicates separate them, and the tests
below exercise each one against a decoy the other cannot reject.

No dump is needed. Translation, pointer reads and the page-table walk all enter
through injected callables, so dicts of the memory that matters are a complete
stand-in -- and they let a page be given two virtual identities, which is the
situation the physical-space membership test exists for.
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.kobject import (
    _MAX_RING_KOBJECTS,
    _MAX_TRUSTED_SPAN,
    _SCAN_SPAN,
    MODULE_KSET_AMBIGUOUS_WARNING,
    MODULE_KSET_NO_BTF_WARNING,
    MODULE_KSET_NO_WALKER_WARNING,
    MODULE_KSET_NOT_FOUND_WARNING,
    MODULE_KSET_RING_OPEN_WARNING,
    _resolve_span,
    recover_module_kset,
)

#: Two deltas, so one physical page can have two virtual identities: the image
#: alias the scan fabricates by arithmetic, and the linear-map address the slab
#: actually hands out for a recycled ``__init`` page.
_IMAGE_DELTA = 0xFFFF_8000_0000_0000
_LINEAR_DELTA = 0xFFFF_0000_0000_0000

_PAGE_MASK = ~0xFFF


@dataclass(frozen=True)
class _Offsets:
    """The member offsets the scan needs, none of which it may assume.

    The defaults are deliberately not the ones any kernel uses. ``kobject.name``
    is 0 on every real kernel and 16 here, so a hardcoded literal is a failure
    rather than a coincidence.
    """

    kset_list: int = 8
    kset_kobj: int = 40
    kobj_name: int = 16
    kobj_entry: int = 24
    kobj_kset: int = 48
    list_next: int = 0


_DEFAULT = _Offsets()

#: A second, equally arbitrary shape. RHEL 8's KABI padding really does move
#: ``module_kobject.mod`` from 64 to 96 and ``kset.uevent_ops`` from 88 to 120,
#: so a layout the scan has never seen is the normal case, not the exotic one.
_RHEL_SHAPED = _Offsets(
    kset_list=24,
    kset_kobj=96,
    kobj_name=8,
    kobj_entry=40,
    kobj_kset=96,
    list_next=0,
)

_BTF_FIELDS: dict[str, tuple[str, str]] = {
    "kset_list": ("kset", "list"),
    "kset_kobj": ("kset", "kobj"),
    "kobj_name": ("kobject", "name"),
    "kobj_entry": ("kobject", "entry"),
    "kobj_kset": ("kobject", "kset"),
    "list_next": ("list_head", "next"),
}

#: The window is kept to 1 KiB of dump so the scan is 128 slots, not 2.6 million.
_INIT_TASK_PHYS = 0x0100_0000
_WINDOW_BYTES = 0x400
_DUMP_SIZE = _INIT_TASK_PHYS + _WINDOW_BYTES

_TRUE_SLOT_PHYS = _INIT_TASK_PHYS + 0x100
_SECOND_SLOT_PHYS = _INIT_TASK_PHYS + 0x180
_DECOY_SLOT_PHYS = _INIT_TASK_PHYS + 0x280
_STRAY_SLOT_PHYS = _INIT_TASK_PHYS + 0x300
#: Near the far edge of the default 1 KiB window, but nowhere near either
#: existing slot -- used only by the `max_span`-override tests below, which
#: need an offset the default window reaches but a shrunk `max_span` does not.
_OVERRIDE_SLOT_PHYS = _INIT_TASK_PHYS + 0x380

#: Everything the window points at lives below it, and inside the dump.
_KSET_PHYS = 0x0020_0000
_NAME_PHYS = 0x0030_0000
_SLAB_KOBJ_PHYS = 0x0040_0000

#: The kset is ``kmalloc``ed, so it is reached through the linear map.
_KSET_VA = _KSET_PHYS + _LINEAR_DELTA
#: The name is a string literal in ``.rodata``.
_NAME_VA = _NAME_PHYS + _IMAGE_DELTA
#: A module's own kobject, embedded in a ``struct module`` allocated at runtime.
_SLAB_KOBJ_VA = _SLAB_KOBJ_PHYS + _LINEAR_DELTA


class _World:
    """Physical memory as plain dicts, plus the two translations that matter."""

    def __init__(self, offsets: _Offsets = _DEFAULT) -> None:
        self.offsets = offsets
        self.pointers: dict[int, int] = {}
        self.strings: dict[int, bytes] = {_NAME_PHYS: b"module"}
        self.image_pages: set[int] = {_INIT_TASK_PHYS & _PAGE_MASK}
        self.walk_overrides: dict[int, int | None] = {}

    def in_image(self, va: int) -> bool:
        """Whether *va* is inside the kernel image.

        The scan rejects image-resident candidates outright, because the kset it
        is looking for is ``kmalloc``ed and so never in the kernel image. Every
        kset in these fixtures is therefore reached through the linear alias.
        """
        return va >= _IMAGE_DELTA

    def va_to_phys(self, va: int) -> int | None:
        """The walker-backed translator: both aliases resolve, nothing else does."""
        if va >= _IMAGE_DELTA:
            return va - _IMAGE_DELTA
        if va >= _LINEAR_DELTA:
            return va - _LINEAR_DELTA
        return None

    def walk(self, va: int) -> int | None:
        """The raw page-table walk: an image alias exists only for image pages."""
        if va in self.walk_overrides:
            return self.walk_overrides[va]
        phys = self.va_to_phys(va)
        if phys is None:
            return None
        if va >= _IMAGE_DELTA and (phys & _PAGE_MASK) not in self.image_pages:
            return None
        return phys

    def read_ptr(self, phys: int) -> int | None:
        return self.pointers.get(phys)

    def put_ptr(self, va: int, value: int) -> None:
        self.pointers[self._phys(va)] = value

    def drop_ptr(self, va: int) -> None:
        """Make the pointer at *va* unreadable, as a vmalloc address is unwalked."""
        self.pointers.pop(self._phys(va), None)

    def _phys(self, va: int) -> int:
        phys = self.va_to_phys(va)
        assert phys is not None, f"test fixture placed something at unmapped {va:#x}"
        return phys


class _Format:
    """The one ``DumpFormat`` member the recovery touches.

    The window is clamped against the physical ranges rather than the file's
    length, because on a LiME or ELF image those are different quantities.
    """

    def __init__(self, size: int) -> None:
        self._size = size

    def physical_ranges(self) -> list[tuple[int, int]]:
        return [(0, self._size)]


class _Dump:
    """The ``MemoryDump`` members the recovery touches, and no others."""

    def __init__(self, world: _World, size: int = _DUMP_SIZE) -> None:
        self._world = world
        self._size = size
        self.format = _Format(size)

    def __len__(self) -> int:
        return self._size

    def read(self, phys: int, size: int) -> bytes:
        """Materialise the window, which the scan unpacks slot by slot.

        The scan reads the window once and parses it in place rather than
        issuing one dump read per slot, so the bytes have to carry the pointers
        `_World` holds -- a stub returning zeros would make every test here pass
        for the wrong reason, by finding no candidates at all.
        """
        if phys < 0 or phys + size > self._size:
            raise ValueError(f"read [{phys:#x}, +{size}) outside the dump")
        window = bytearray(size)
        for slot_phys, value in self._world.pointers.items():
            offset = slot_phys - phys
            if 0 <= offset <= size - 8:
                window[offset : offset + 8] = value.to_bytes(8, "little")
        return bytes(window)

    def read_cstring(self, phys: int, max_len: int = 256) -> bytes:
        if phys >= self._size:
            raise ValueError(f"read_cstring at {phys:#x} outside the dump")
        data = self._world.strings.get(phys)
        if data is None:
            raise ValueError(f"no string at {phys:#x}")
        return data[:max_len]


def _btf_table(offsets: _Offsets = _DEFAULT, *, without: str | None = None) -> BTFTypeTable:
    """Describe kset, kobject and list_head, optionally dropping one member."""
    members: dict[str, list[BTFMember]] = {"kset": [], "kobject": [], "list_head": []}
    for attr, (struct_name, member_name) in _BTF_FIELDS.items():
        if attr == without:
            continue
        offset: int = getattr(offsets, attr)
        members[struct_name].append(
            BTFMember(name=member_name, type_id=0, bit_offset=offset * 8),
        )
    # ``prev`` is never read, but it keeps list_head populated when ``next`` is
    # dropped, so that case tests a missing member rather than a missing struct.
    members["list_head"].append(
        BTFMember(name="prev", type_id=0, bit_offset=(offsets.list_next + 8) * 8),
    )
    types = [BTFType(id=0, kind=BTFKind.VOID, name="", size=0, members=[])]
    for struct_name, struct_members in members.items():
        types.append(
            BTFType(
                id=len(types),
                kind=BTFKind.STRUCT,
                name=struct_name,
                size=256,
                members=struct_members,
            )
        )
    return BTFTypeTable(types)


def _world_with_a_kset(offsets: _Offsets = _DEFAULT, *, name_va: int = _NAME_VA) -> _World:
    """A world holding one kset whose ``kobj.name`` reads "module"."""
    world = _World(offsets)
    world.put_ptr(_KSET_VA + offsets.kset_kobj + offsets.kobj_name, name_va)
    return world


def _place_slot(world: _World, phys: int) -> int:
    """Store the kset's address at *phys*, returning the slot's image VA."""
    world.pointers[phys] = _KSET_VA
    return phys + _IMAGE_DELTA


def _container_va(world: _World, slot_phys: int, delta: int = _IMAGE_DELTA) -> int:
    """The kobject that would own *slot_phys* as its ``kset`` member, seen via *delta*."""
    return slot_phys - world.offsets.kobj_kset + delta


def _close_ring(world: _World, member_vas: list[int]) -> None:
    """Link *member_vas* onto ``kset->list`` the way the kernel does, and close it."""
    off = world.offsets
    head = _KSET_VA + off.kset_list
    chain = [va + off.kobj_entry for va in member_vas]
    world.put_ptr(head + off.list_next, chain[0] if chain else head)
    for node, nxt in zip(chain, [*chain[1:], head], strict=True):
        world.put_ptr(node + off.list_next, nxt)


def _recover(
    world: _World,
    *,
    btf_table: BTFTypeTable | None = None,
    with_walker: bool = True,
    max_span: int | None = None,
) -> tuple[int | None, str]:
    """Run the recovery against dicts standing in for a dump and its page tables.

    *max_span* defaults to None, matching every test written before this
    parameter existed: the recovery falls back to `_SCAN_SPAN` exactly as it
    did when the parameter did not exist.
    """
    return recover_module_kset(
        _Dump(world),  # type: ignore[arg-type]
        X86_64Arch(),
        _INIT_TASK_PHYS,
        image_delta=_IMAGE_DELTA,
        btf_table=btf_table if btf_table is not None else _btf_table(world.offsets),
        read_ptr=world.read_ptr,
        va_to_phys=world.va_to_phys,
        in_image=world.in_image,
        walk=world.walk if with_walker else None,
        max_span=max_span,
    )


class TestRecovery:
    def test_a_lone_slot_naming_the_kset_is_recovered(self) -> None:
        """The uncontested case: one slot, one kset, one closed ring."""
        world = _world_with_a_kset()
        slot_va = _place_slot(world, _TRUE_SLOT_PHYS)
        _close_ring(world, [_SLAB_KOBJ_VA])

        found, refusal = _recover(world)

        assert found == slot_va
        assert refusal == ""

    def test_an_image_resident_candidate_is_rejected_before_it_is_read(self) -> None:
        """A kset is ``kmalloc``ed, so an image address is not one.

        The decoy here points at the *same* object through its image alias, so
        it would translate, read "module", and survive every later predicate --
        the regime test is the only thing that rejects it. Pinning it matters
        for cost as much as correctness: the window is dense in image pointers,
        and without this each one would pay a page-table walk under the
        walk-first resolver.
        """
        world = _world_with_a_kset()
        slot_va = _place_slot(world, _TRUE_SLOT_PHYS)
        world.pointers[_STRAY_SLOT_PHYS] = _KSET_PHYS + _IMAGE_DELTA
        _close_ring(world, [_SLAB_KOBJ_VA])

        found, refusal = _recover(world)

        assert found == slot_va
        assert refusal == ""

    def test_the_answer_is_the_slot_not_the_kset(self) -> None:
        """Vol3 dereferences one level, so naming the kset would be silently wrong.

        The two addresses are in different regimes and differ by megabytes here,
        which is the only reason this mistake would ever be caught downstream.
        """
        world = _world_with_a_kset()
        _place_slot(world, _TRUE_SLOT_PHYS)
        _close_ring(world, [_SLAB_KOBJ_VA])

        found, _ = _recover(world)

        assert found == _TRUE_SLOT_PHYS + _IMAGE_DELTA
        assert found != _KSET_VA
        assert found != _KSET_PHYS + _IMAGE_DELTA

    def test_a_module_kobjects_own_kset_member_is_rejected(self) -> None:
        """The impostor that matters: a genuine pointer to the right object.

        Its container sits on the ring the kset itself heads, which is a fact
        about what the kernel links rather than about what the bytes look like.
        """
        world = _world_with_a_kset()
        slot_va = _place_slot(world, _TRUE_SLOT_PHYS)
        decoy_va = _place_slot(world, _DECOY_SLOT_PHYS)
        _close_ring(world, [_container_va(world, _DECOY_SLOT_PHYS), _SLAB_KOBJ_VA])

        found, refusal = _recover(world)

        assert world.walk(decoy_va) == _DECOY_SLOT_PHYS, "the round-trip cannot reject it"
        assert found == slot_va
        assert refusal == ""

    def test_ring_membership_is_compared_in_physical_space(self) -> None:
        """A recycled page is on the ring under a VA the scan never computes.

        The slab reaches the freed ``__init`` kobject through the linear map;
        the scan fabricates an image alias for the same page. Only the physical
        address is common to both, so a virtual comparison would seat the
        impostor's container off the ring and let it survive.
        """
        world = _world_with_a_kset()
        slot_va = _place_slot(world, _TRUE_SLOT_PHYS)
        decoy_va = _place_slot(world, _DECOY_SLOT_PHYS)
        linear_identity = _container_va(world, _DECOY_SLOT_PHYS, _LINEAR_DELTA)
        image_identity = _container_va(world, _DECOY_SLOT_PHYS, _IMAGE_DELTA)
        _close_ring(world, [linear_identity])

        found, refusal = _recover(world)

        assert linear_identity != image_identity
        assert world.va_to_phys(linear_identity) == world.va_to_phys(image_identity)
        assert world.walk(decoy_va) == _DECOY_SLOT_PHYS, "the round-trip cannot reject it"
        assert found == slot_va
        assert refusal == ""

    def test_a_slot_that_fails_the_image_round_trip_is_rejected(self) -> None:
        """The blind spot the ring test has: an impostor that is not a kobject.

        Nothing on the ring relates to this slot, so only ``walk(va) == phys``
        can reject it -- and it fails because the image alias the scan invents
        for a recycled page resolves somewhere else.
        """
        world = _world_with_a_kset()
        slot_va = _place_slot(world, _TRUE_SLOT_PHYS)
        stray_va = _place_slot(world, _STRAY_SLOT_PHYS)
        world.walk_overrides[stray_va] = _STRAY_SLOT_PHYS + 0x1000
        _close_ring(world, [_SLAB_KOBJ_VA])

        found, refusal = _recover(world)

        assert _container_va(world, _STRAY_SLOT_PHYS) != _SLAB_KOBJ_VA
        assert found == slot_va
        assert refusal == ""

    def test_every_offset_is_read_from_btf(self) -> None:
        """A second layout, with both discriminators still doing their work.

        ``kobj_kset`` and ``kobj_entry`` move, so a scan that memorised either
        would place the impostor's container somewhere it is not and admit it.
        """
        world = _world_with_a_kset(_RHEL_SHAPED)
        slot_va = _place_slot(world, _TRUE_SLOT_PHYS)
        _place_slot(world, _DECOY_SLOT_PHYS)
        _close_ring(world, [_container_va(world, _DECOY_SLOT_PHYS), _SLAB_KOBJ_VA])

        found, refusal = _recover(world)

        assert found == slot_va
        assert refusal == ""


class TestAbstention:
    def test_no_walker_declines_before_anything_is_read(self) -> None:
        """Both discriminators need the walk, and so does reaching a kmalloced kset."""
        world = _world_with_a_kset()
        _place_slot(world, _TRUE_SLOT_PHYS)
        _close_ring(world, [_SLAB_KOBJ_VA])

        found, refusal = _recover(world, with_walker=False)

        assert found is None
        assert refusal == MODULE_KSET_NO_WALKER_WARNING

    def test_a_window_naming_no_kset_is_simply_absent(self) -> None:
        """Absent, not withheld: nothing was found, so nothing was suppressed."""
        world = _world_with_a_kset()
        world.strings[_NAME_PHYS] = b"bus"
        _place_slot(world, _TRUE_SLOT_PHYS)
        _close_ring(world, [_SLAB_KOBJ_VA])

        found, refusal = _recover(world)

        assert found is None
        assert refusal == MODULE_KSET_NOT_FOUND_WARNING.format(
            _SCAN_SPAN // (1024 * 1024),
            "default",
        )

    def test_an_untranslatable_name_pointer_is_skipped_not_raised(self) -> None:
        """A kset-shaped object whose name is in unmapped memory must not crash."""
        world = _world_with_a_kset(name_va=0x0000_0000_DEAD_BEEF)
        _place_slot(world, _TRUE_SLOT_PHYS)
        _close_ring(world, [_SLAB_KOBJ_VA])

        found, refusal = _recover(world)

        assert found is None
        assert refusal == MODULE_KSET_NOT_FOUND_WARNING.format(
            _SCAN_SPAN // (1024 * 1024),
            "default",
        )

    def test_a_name_the_dump_cannot_read_is_skipped_not_raised(self) -> None:
        """The name translates and the read still fails; the dump is not complete."""
        world = _world_with_a_kset(name_va=_NAME_PHYS + 0x2000 + _IMAGE_DELTA)
        _place_slot(world, _TRUE_SLOT_PHYS)
        _close_ring(world, [_SLAB_KOBJ_VA])

        found, refusal = _recover(world)

        assert found is None
        assert refusal == MODULE_KSET_NOT_FOUND_WARNING.format(
            _SCAN_SPAN // (1024 * 1024),
            "default",
        )

    def test_an_open_ring_is_a_refusal_not_an_empty_ring(self) -> None:
        """Non-membership was never established, so no candidate is proven."""
        world = _world_with_a_kset()
        _place_slot(world, _TRUE_SLOT_PHYS)
        _place_slot(world, _DECOY_SLOT_PHYS)
        _close_ring(world, [_SLAB_KOBJ_VA, _container_va(world, _DECOY_SLOT_PHYS)])
        world.drop_ptr(_SLAB_KOBJ_VA + world.offsets.kobj_entry + world.offsets.list_next)

        found, refusal = _recover(world)

        assert found is None
        assert refusal == MODULE_KSET_RING_OPEN_WARNING.format(_MAX_RING_KOBJECTS)

    def test_a_truncated_ring_never_accepts_the_impostor_it_did_not_reach(self) -> None:
        """The measured failure: the walk stalls in vmalloc and the decoys survive.

        The only candidate here is an impostor, and the ring breaks before the
        node that proves it. Treating the partial ring as an empty one publishes
        a loaded module's ``kobject.kset`` under the global's name.
        """
        world = _world_with_a_kset()
        _place_slot(world, _DECOY_SLOT_PHYS)
        _close_ring(world, [_SLAB_KOBJ_VA, _container_va(world, _DECOY_SLOT_PHYS)])
        world.drop_ptr(_SLAB_KOBJ_VA + world.offsets.kobj_entry + world.offsets.list_next)

        found, refusal = _recover(world)

        assert found is None
        assert refusal == MODULE_KSET_RING_OPEN_WARNING.format(_MAX_RING_KOBJECTS)

    def test_the_ring_walk_is_bounded(self) -> None:
        """A ring that never reaches the head must terminate, not hang the run."""
        world = _world_with_a_kset()
        _place_slot(world, _TRUE_SLOT_PHYS)
        node = _SLAB_KOBJ_VA + world.offsets.kobj_entry
        world.put_ptr(_KSET_VA + world.offsets.kset_list + world.offsets.list_next, node)
        world.put_ptr(node + world.offsets.list_next, node)

        found, refusal = _recover(world)

        assert found is None
        assert refusal == MODULE_KSET_RING_OPEN_WARNING.format(_MAX_RING_KOBJECTS)

    def test_two_survivors_are_withheld_with_both_counts(self) -> None:
        """Three slots name the kset, one is provably a module's; two remain.

        The counts differ so the message cannot report one number twice, and the
        wording has to be *withheld*: the object was found and no slot named.
        """
        world = _world_with_a_kset()
        _place_slot(world, _TRUE_SLOT_PHYS)
        _place_slot(world, _SECOND_SLOT_PHYS)
        _place_slot(world, _DECOY_SLOT_PHYS)
        _close_ring(world, [_container_va(world, _DECOY_SLOT_PHYS)])

        found, refusal = _recover(world)

        assert found is None
        assert refusal == MODULE_KSET_AMBIGUOUS_WARNING.format(3, 2)
        assert "3 slots" in refusal
        assert "2 of them" in refusal


@pytest.mark.parametrize("missing", sorted(_BTF_FIELDS))
def test_any_missing_btf_offset_declines(missing: str) -> None:
    """Six offsets, six refusals: two of them are not constants across kernels.

    Substituting a literal for any one of them is right until it is not, so an
    absent member has to stop the scan rather than start a guess.
    """
    world = _world_with_a_kset()
    _place_slot(world, _TRUE_SLOT_PHYS)
    _close_ring(world, [_SLAB_KOBJ_VA])

    found, refusal = _recover(world, btf_table=_btf_table(without=missing))

    assert found is None
    assert refusal == MODULE_KSET_NO_BTF_WARNING


class TestSpanBounding:
    """`max_span` bounds the window, not just the refusal's wording.

    The fixture's own dump is 1 KiB (`_WINDOW_BYTES`), dwarfed by both
    `_SCAN_SPAN` (20 MiB) and any realistic `max_span` -- so with neither
    parameter shrunk below `_WINDOW_BYTES`, `_read_window`'s segment clamp is
    what stops the read, and every candidate in the fixture is "in the window"
    regardless of `max_span`. These tests pass a `max_span` smaller than
    `_WINDOW_BYTES`, so the measured bound -- not the segment clamp -- is what
    binds, and slot placement either side of it is what the window actually
    reads.

    `max_span` replaces `_SCAN_SPAN` outright, in both directions. The fixture
    dump is a KiB, so no offset in it can literally sit past the real 20 MiB
    default the way ``ubuntu-22.04-x86``'s 20.02 MiB `.bss` does -- what is
    provable here is the mechanism. The same slot, at a fixed offset the
    un-shrunk default already reaches, is found when `max_span` also covers
    that offset and missed when a smaller `max_span` does not -- and the
    covering `max_span` in
    `test_a_span_larger_than_the_default_still_finds_the_slot` is itself
    larger than `_SCAN_SPAN`, which is the actual shape of the corpus fix.
    """

    _MAX_SPAN = 0x200

    def test_a_slot_just_inside_the_measured_span_is_found(self) -> None:
        """The last pointer-aligned offset the scan loop reaches at this span.

        `_named_kset_slots` walks `range(0, len(window) - ptr_size + 1,
        ptr_size)`, so with an 0x200-byte window and an 8-byte pointer the
        final offset visited is 0x1F8 -- placing the slot there, rather than
        at 0x1FF or another unaligned byte, is what makes this a boundary test
        of the span and not of pointer alignment.
        """
        world = _world_with_a_kset()
        slot_va = _place_slot(world, _INIT_TASK_PHYS + 0x1F8)
        _close_ring(world, [_SLAB_KOBJ_VA])

        found, refusal = _recover(world, max_span=self._MAX_SPAN)

        assert found == slot_va
        assert refusal == ""

    def test_a_slot_at_the_measured_span_boundary_is_not_found(self) -> None:
        """One pointer-width past the last offset `test_..._is_found` reaches.

        `dump.read` is asked for exactly `max_span` bytes, so a slot placed at
        `init_task_phys + max_span` is not merely rejected by the scan -- it
        never appears in the window at all. If `_read_window` ignored
        `max_span` in favour of the segment clamp, this slot (well inside the
        1 KiB fixture dump) would be found, and this test would fail.
        """
        world = _world_with_a_kset()
        _place_slot(world, _INIT_TASK_PHYS + self._MAX_SPAN)
        _close_ring(world, [_SLAB_KOBJ_VA])

        found, refusal = _recover(world, max_span=self._MAX_SPAN)

        assert found is None
        assert refusal == MODULE_KSET_NOT_FOUND_WARNING.format(
            self._MAX_SPAN // (1024 * 1024),
            "measured",
        )

    def test_a_span_larger_than_the_default_still_finds_the_slot(self) -> None:
        """A `max_span` bigger than `_SCAN_SPAN` is honoured, not clamped to it."""
        world = _world_with_a_kset()
        slot_va = _place_slot(world, _OVERRIDE_SLOT_PHYS)
        _close_ring(world, [_SLAB_KOBJ_VA])

        found, refusal = _recover(world, max_span=_SCAN_SPAN * 2)

        assert found == slot_va
        assert refusal == ""

    def test_a_span_smaller_than_the_slots_offset_misses_it(self) -> None:
        """The same slot, with only `max_span` shrunk below its offset.

        `_SCAN_SPAN` alone -- the pre-existing default -- would have found this
        slot; only a `max_span` that is actually enforced, rather than
        silently overridden by the default, can make this refuse. If
        `_read_window` fell back to `_SCAN_SPAN` whenever it was larger than
        `max_span`, this slot (at offset 0x380, comfortably below both) would
        still be found, and this test would fail.
        """
        world = _world_with_a_kset()
        _place_slot(world, _OVERRIDE_SLOT_PHYS)
        _close_ring(world, [_SLAB_KOBJ_VA])
        max_span = 0x200

        found, refusal = _recover(world, max_span=max_span)

        assert found is None
        assert refusal == MODULE_KSET_NOT_FOUND_WARNING.format(
            max_span // (1024 * 1024),
            "measured",
        )

    def test_max_span_none_is_explicitly_the_default_bound(self) -> None:
        """``None`` reads as "no measurement was available", not a bad one.

        Distinct from `TestResolveSpan`'s sanity-cap fallback, which reaches
        the same `_SCAN_SPAN`/"default" pair by rejecting a measurement that
        *was* supplied. Nothing is placed in the window at all here, because
        what is pinned is the refusal's wording, not the search around it.
        """
        world = _world_with_a_kset()

        found, refusal = _recover(world, max_span=None)

        assert found is None
        assert refusal == MODULE_KSET_NOT_FOUND_WARNING.format(
            _SCAN_SPAN // (1024 * 1024),
            "default",
        )


class TestResolveSpan:
    """`_resolve_span`'s sanity cap, tested directly at its boundary values.

    Driven against the helper itself rather than through `_recover`, because
    what is under test is exact boundary arithmetic -- `_MAX_TRUSTED_SPAN`
    itself, one below, one above, and the two non-positive cases -- which a
    scan-level test would only obscure behind window reads and slot placement.
    """

    @pytest.mark.parametrize("bad_span", [0, -1])
    def test_a_non_positive_span_falls_back_to_default(self, bad_span: int) -> None:
        """Neither zero nor a negative distance can bound a window above init_task."""
        assert _resolve_span(bad_span) == (_SCAN_SPAN, "default")

    def test_a_span_above_the_cap_falls_back_to_default(self) -> None:
        """One byte past the cap is treated as corrupt, not clamped to it."""
        assert _resolve_span(_MAX_TRUSTED_SPAN + 1) == (_SCAN_SPAN, "default")

    def test_the_cap_itself_is_still_trusted(self) -> None:
        """The cap is inclusive: exactly `_MAX_TRUSTED_SPAN` is measured, not default."""
        assert _resolve_span(_MAX_TRUSTED_SPAN) == (_MAX_TRUSTED_SPAN, "measured")

    def test_an_oversized_measurement_reaches_the_scan_as_default_via_recover(
        self,
    ) -> None:
        """The wiring, not just the helper: `recover_module_kset` calls
        `_resolve_span` itself rather than trusting `max_span` directly, so an
        oversized value driven all the way through `recover_module_kset` still
        falls back to `_SCAN_SPAN`/"default". If `_resolve_span`'s cap check
        were removed, the refusal would report ``"measured"`` and a span far
        larger than `_SCAN_SPAN` // (1024 * 1024), and this assertion would
        fail.
        """
        world = _world_with_a_kset()
        world.strings[_NAME_PHYS] = b"bus"
        _place_slot(world, _TRUE_SLOT_PHYS)
        _close_ring(world, [_SLAB_KOBJ_VA])

        found, refusal = _recover(world, max_span=_MAX_TRUSTED_SPAN + 1)

        assert found is None
        assert refusal == MODULE_KSET_NOT_FOUND_WARNING.format(
            _SCAN_SPAN // (1024 * 1024),
            "default",
        )

    def test_the_cap_is_never_tighter_than_the_default(self) -> None:
        """`_MAX_TRUSTED_SPAN` exists to reject corrupt measurements, not to
        second-guess a good one -- so it must never sit below `_SCAN_SPAN`. If
        it ever did, a measured span in ``(_SCAN_SPAN, _MAX_TRUSTED_SPAN)``
        would be impossible and the fallback `_resolve_span` reaches on
        rejection would itself already be out of range.
        """
        assert _MAX_TRUSTED_SPAN > _SCAN_SPAN
