"""The ``iomem_resource`` recovery: its scan, its children check and its step.

Moved verbatim out of ``pakunoda.data_symbols`` (R251).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from itertools import compress
from typing import TYPE_CHECKING, ClassVar

from pakunoda.init_task import btf_member_offset
from pakunoda.recovery._reads import (
    is_printable_text,
    read_c_string,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.translate import VirtualTranslator
    from pakunoda.init_task import InitTaskResult
    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.symbol_synthesis.context import _Phases
    from pakunoda.symbol_synthesis.frames import _KaslrFrame
    from pakunoda.symbol_synthesis.reporting import _Publication


from pakunoda.symbol_synthesis._log import logger
from pakunoda.symbol_synthesis.namespaces import _published_derivation
from pakunoda.symbol_synthesis.readers import _no_phys_pointer, _VaReader
from pakunoda.symbol_synthesis.sources import (
    DerivationSource,
    _corroborate,
    _only_if_image_resident,
)

#: Said when BTF cannot describe the fields the ``iomem_resource`` scan reads.
#:
#: Nothing in the kernel points at ``iomem_resource``: it is the root of the
#: I/O memory tree, so every ``struct resource`` reachable from it is a
#: *child*, and children are exactly what must not be published under its name.
#: It is therefore identified by its own field values, which means the layout
#: has to be known and a pre-BTF kernel gets this silence rather than a guess.
IOMEM_NO_BTF_SILENCE = (
    "BTF does not describe struct resource's {} member, and the root of the "
    "I/O memory tree is identified by its field values rather than by anything "
    "pointing at it"
)


#: Said when ``start`` and ``end`` are not adjacent same-width fields.
#:
#: ``resource_size_t`` is 4 bytes on a 32-bit kernel without PAE and 8
#: everywhere else, and ``struct resource`` opens with ``start`` immediately
#: followed by ``end`` on every release from 2.6 to 6.x. That adjacency is how
#: this scan learns the width without a second BTF query, so a layout where it
#: does not hold is one this scan has no right to read.
IOMEM_ODD_FIELD_WIDTH_SILENCE = (
    "BTF puts struct resource's 'end' {} bytes after its 'start', and "
    "resource_size_t is 4 or 8 bytes wide on every port"
)


#: Said when the ``iomem_resource`` scan window could not be read.
#: The counterpart of :data:`INIT_MM_SCAN_UNREADABLE_WARNING` for this scan:
#: the window is not part of the dump, so no candidate was ever inspected.
IOMEM_SCAN_UNREADABLE_SILENCE = (
    "the {}-byte .data window around init_task at physical {:#x} could not be read from the dump"
)


#: Said when the window was read and nothing in it is the tree root.
#:
#: The four tests are quoted in the text because each one rejects a different
#: impostor and an operator reading a refusal needs to know which held. A child
#: node has a non-NULL ``parent``; ``ioport_resource``, which sits 64 bytes
#: away in the same ``.data`` and shares ``start == 0`` and a NULL parent, has
#: ``end == 0xffff`` and is named ``"PCI IO"``.
IOMEM_SCAN_NO_CANDIDATE_SILENCE = (
    "no struct resource in the {}-byte window around init_task is a tree root: "
    "none has start 0, an all-ones end of at least 32 bits, a NULL parent and "
    "a name reading {!r}"
)


#: Said when more than one slot in the window passes the root-of-the-tree test.
#:
#: Refused rather than resolved, like every other ambiguity in this module.
#: There is exactly one root of the I/O memory tree, so a second match means
#: the test is not the discriminator it is claimed to be, and preferring the
#: one nearer ``init_task`` would publish a proximity guess as an identification.
IOMEM_SCAN_AMBIGUOUS_SILENCE = (
    "{count} slots in the window pass the root-of-the-tree test ({addresses}), "
    "where exactly one must, so the window does not identify it"
)


#: Said of the children-up ``iomem_resource`` derivation, each with its reason.
#:
#: The second derivation tests the root scan's candidate by evidence the scan
#: never read: the candidate's ``child`` pointer and, down the sibling chain,
#: every top-level child's ``parent`` and ``name``. A genuine root is the
#: parent of every one of its children; a byte copy or a stale initialiser has
#: no children whose ``parent`` names it.
IOMEM_CHILDREN_NO_CANDIDATE_SILENCE = (
    "there is no root candidate to test, because the .data scan did not answer"
)


IOMEM_CHILDREN_NO_BTF_SILENCE = (
    "BTF does not describe struct resource's {} member, which the walk down "
    "the root's children reads"
)


IOMEM_CHILDREN_BROKEN_SILENCE = "the child chain under {root:#x} breaks at {node:#x}: {why}"


IOMEM_CHILDREN_TOO_FEW_SILENCE = (
    "the candidate at {root:#x} has {count} top-level child(ren) naming it as "
    "parent, and at least {needed} must"
)


# ------------------------------------------------------------------
# Scan for init_mm in .data section
# ------------------------------------------------------------------


#: The name Linux gives the root of the I/O memory tree, with its terminator.
#:
#: Measured, not assumed. ``kernel/resource.c`` has declared
#: ``iomem_resource = { .name = "PCI mem", ... }`` since 2.4, and the literal is
#: present in every dump in the validation corpus: CentOS 7 (3.10), Debian
#: lenny (2.6.26, i386), Ubuntu 22.04 (6.5.0-41), Ubuntu 24.04 arm64 (6.8) and
#: the 6.14 calibration image. The trailing NUL is part of the pattern so a
#: longer name beginning "PCI mem" cannot match, and because the neighbouring
#: ``ioport_resource`` -- which shares ``start == 0`` and a NULL parent -- is
#: named ``"PCI IO"`` and is laid out immediately after it in the same
#: ``.data``, eight bytes further along the same string pool.
_IOMEM_ROOT_NAME = b"PCI mem\x00"


#: tunable -- how far either side of ``init_task`` the ``iomem_resource`` scan
#: looks. Measured on ``memory.vmem`` (6.5.0-41, x86_64): ``iomem_resource``
#: sits 0x72a80 bytes -- 470 KiB -- above ``init_task``, well inside this
#: window. It no longer matches `_INIT_MM_SCAN_RADIUS`, which was widened for a
#: symbol measured five times further out; the two radii are separate
#: measurements of separate distances and a shared value would only hide that.
_IOMEM_SCAN_RADIUS = 4 * 1024 * 1024


#: tunable -- top-level children that must name the candidate as parent. Two,
#: not one: a single back-pointer could be coincidence, and every booted kernel
#: registers several ("System RAM", "Reserved", the PCI bus windows).
_IOMEM_MIN_CHILDREN = 2


#: tunable -- bound on the sibling walk; a real top-level list holds dozens to
#: a few hundred entries, so the bound only stops a corrupt or cyclic chain.
_IOMEM_MAX_CHILDREN = 4096


#: tunable -- bytes read for a child's name, NUL included. Both a read length
#: and a plausibility cap: `read_c_string` reads this many bytes and accepts
#: the name only when its NUL falls inside them, so a longer name reads as "not
#: a printable string" and silences the whole children derivation. It used to
#: be 64 on the theory that resource names are short literals; on device-tree
#: platforms they are ``dev_name + " " + res->name`` and run longer -- the
#: Pixel 7 images carry 8 of 304 top-level children with 65-byte names
#: (``1a4f1300.dcphy_m0s4s4s4s4s4_csi0 dcphy_m0s4s4s4s4s4_csi0@1A4F1300``),
#: which withheld ``iomem_resource`` there. Raising it changes nothing for a
#: name that already fit: the read stops at the first page that does not
#: translate (`_VaReader.raw`), and the name is the text before the first NUL.
#: The printable-text test is unchanged.
_IOMEM_CHILD_NAME_MAX = 256


#: The smallest all-ones ``end`` this scan will accept as a tree root.
#:
#: ``iomem_resource.end`` is the highest addressable physical byte: ``-1`` as
#: ``kernel/resource.c`` initialises it, narrowed on x86 to
#: ``(1 << boot_cpu_data.x86_phys_bits) - 1`` by ``setup_arch``. Measured
#: 0x1fffffffffff (45 physical address bits) on ``memory.vmem``. Requiring at
#: least 32 bits of ones is what separates it from ``ioport_resource``, whose
#: ``end`` is 0xffff and which passes every other test here.
_IOMEM_MIN_END_BITS = 32


def _is_all_ones(value: int) -> bool:
    """Whether *value* is a non-zero run of set bits from bit 0 upwards.

    ``2**n - 1`` for some ``n``, which is the shape of a maximum-address bound
    and not the shape of a length, an offset or an ordinary pointer. Written as
    a mask test rather than a power-of-two check on ``value + 1`` so that the
    all-ones 64-bit case -- the value ``kernel/resource.c`` starts with, and the
    one an architecture that never narrows it keeps -- is accepted rather than
    overflowing into a 65-bit ``1 << 64``.
    """
    return value != 0 and (value & (value + 1)) == 0


def _iomem_field_offsets(
    btf_table: BTFTypeTable,
) -> tuple[dict[str, int] | None, str]:
    """Resolve the ``struct resource`` members the root test reads, or say why not.

    Four members and no more: ``start`` and ``end`` carry the bound that only a
    root holds, ``parent`` is what every child has and the root does not, and
    ``name`` carries the string that settles it. ``sibling``, ``child``,
    ``flags`` and ``desc`` are deliberately unread -- each would be one more
    member a version could rename or drop, buying no separation the four
    already give.
    """
    resolved, missing = _resource_offsets(btf_table, ("start", "end", "name", "parent"))
    if resolved is None:
        return None, IOMEM_NO_BTF_SILENCE.format(missing)
    return resolved, ""


def _iomem_children_derivation(
    root: DerivationSource,
    btf_table: BTFTypeTable,
    reader: _VaReader,
) -> DerivationSource:
    """Confirm the root scan's candidate from below: its children name it.

    Independent of the scan in evidence, not in hypothesis. The scan reads the
    candidate's own ``start``/``end``/``name``/``parent``; this reads only its
    ``child`` pointer and then, along the bounded sibling chain, each top-level
    child's ``parent`` and ``name``. Every child must name the candidate as its
    parent and carry a printable name ("System RAM", "Reserved", ...), and at
    least `_IOMEM_MIN_CHILDREN` must exist. It can confirm the scan's address
    or stay silent; it can never offer a different one.
    """
    name = "the walk down the root candidate's children"
    if root.va is None:
        return DerivationSource(name, None, IOMEM_CHILDREN_NO_CANDIDATE_SILENCE)
    offsets, missing = _resource_tree_offsets(btf_table)
    if offsets is None:
        return DerivationSource(name, None, IOMEM_CHILDREN_NO_BTF_SILENCE.format(missing))
    count, broken = _count_named_children(root.va, offsets, reader)
    if broken:
        return DerivationSource(name, None, broken)
    if count < _IOMEM_MIN_CHILDREN:
        return DerivationSource(
            name,
            None,
            IOMEM_CHILDREN_TOO_FEW_SILENCE.format(
                root=root.va,
                count=count,
                needed=_IOMEM_MIN_CHILDREN,
            ),
        )
    return DerivationSource(f"{name} ({count} children name it as parent)", root.va)


def _resource_tree_offsets(btf_table: BTFTypeTable) -> tuple[dict[str, int] | None, str]:
    """``struct resource``'s tree members the children walk reads, or what is missing."""
    return _resource_offsets(btf_table, ("name", "parent", "sibling", "child"))


def _resource_offsets(
    btf_table: BTFTypeTable,
    members: Sequence[str],
) -> tuple[dict[str, int] | None, str]:
    """``struct resource``'s *members* by offset, or None and the missing ones.

    The missing members come back ``/``-joined in *members* order, bare: each
    caller words its own silence around them.
    """
    resolved = {m: btf_member_offset(btf_table, "resource", m) for m in members}
    missing = [m for m, offset in resolved.items() if offset is None]
    if missing:
        return None, "/".join(missing)
    return {m: offset for m, offset in resolved.items() if offset is not None}, ""


def _count_named_children(
    root_va: int,
    offsets: Mapping[str, int],
    reader: _VaReader,
) -> tuple[int, str]:
    """Walk *root_va*'s top-level children; ``(count, "")`` or ``(n, why_it_broke)``."""
    holder = root_va
    node = reader.ptr(root_va + offsets["child"])
    seen: set[int] = set()
    while node and len(seen) < _IOMEM_MAX_CHILDREN:
        why = _child_defect(node, root_va, offsets, reader, seen)
        if why:
            return len(seen), IOMEM_CHILDREN_BROKEN_SILENCE.format(
                root=root_va,
                node=node,
                why=why,
            )
        seen.add(node)
        holder, node = node, reader.ptr(node + offsets["sibling"])
    if node is None:
        return len(seen), IOMEM_CHILDREN_BROKEN_SILENCE.format(
            root=root_va,
            node=holder,
            why="its child or sibling pointer is unreadable",
        )
    return len(seen), ""


def _child_defect(
    node: int,
    root_va: int,
    offsets: Mapping[str, int],
    reader: _VaReader,
    seen: set[int],
) -> str:
    """Why *node* is not a genuine top-level child of *root_va*, or ``""``."""
    if node in seen:
        return "the sibling chain loops"
    parent = reader.ptr(node + offsets["parent"])
    if parent != root_va:
        shown = "unreadable" if parent is None else f"{parent:#x}"
        return f"its parent is {shown}, not the candidate"
    name_va = reader.ptr(node + offsets["name"])
    label = (
        None
        if not name_va
        else read_c_string(
            reader.raw,
            name_va,
            _IOMEM_CHILD_NAME_MAX,
            is_printable_text,
        )
    )
    if label is None:
        return "its name is not a printable string"
    return ""


def _scan_for_iomem_resource(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    *,
    image_delta: int,
    btf_table: BTFTypeTable,
    va_to_phys: Callable[[int], int | None],
) -> DerivationSource:
    """Find ``iomem_resource`` by the properties only a tree root can hold.

    ``linux.iomem`` requires the symbol outright, and nothing in the kernel
    points at it: it is the root of the I/O memory tree, so every
    ``struct resource`` a pointer chain could reach from it is a *child*, and a
    child published under the root's name would make Volatility print one
    device's window as the whole address space. So it is identified by its own
    contents instead, on four tests that a child cannot pass together:

    * ``parent`` is NULL -- true of the two roots and of nothing below them;
    * ``start`` is 0 -- the tree covers physical memory from zero;
    * ``end`` is an unbroken run of at least 32 set bits -- the highest
      addressable physical byte, ``-1`` as ``kernel/resource.c`` writes it and
      ``(1 << x86_phys_bits) - 1`` after ``setup_arch`` narrows it on x86;
    * ``name`` points at :data:`_IOMEM_ROOT_NAME`.

    The last is what separates it from ``ioport_resource``, the only other root,
    which sits 64 bytes away in the same ``.data`` and passes the first two --
    its ``end`` is 0xffff, so the 32-bit floor rejects it as well, and the two
    tests are kept independent rather than collapsed because a port whose
    ``x86_phys_bits`` reading is unavailable is a plausible future and a decoy
    named ``"PCI IO"`` is not.

    Returns a `DerivationSource`, silent with a reason rather than raising, so
    that `_corroborate` can weigh it against the symbol table's own answer and
    report both silences when neither speaks.
    """
    name = "the .data scan for the root of the I/O memory tree"
    offsets, silence = _iomem_field_offsets(btf_table)
    if offsets is None:
        return DerivationSource(name, None, silence)
    width = offsets["end"] - offsets["start"]
    if width not in (4, 8):
        return DerivationSource(name, None, IOMEM_ODD_FIELD_WIDTH_SILENCE.format(width))
    footprint = _iomem_footprint(offsets, width, arch.pointer_size)
    scan_start = max(0, init_task_phys - _IOMEM_SCAN_RADIUS)
    window, unreadable = _read_iomem_window(dump, scan_start, footprint)
    if window is None:
        return DerivationSource(name, None, unreadable)
    found = _iomem_root_candidates(
        window,
        dump,
        arch,
        offsets=offsets,
        footprint=footprint,
        ptr_size=arch.pointer_size,
        bound_fmt=arch.struct_format("I" if width == 4 else "Q"),
        ptr_fmt=arch.pointer_format,
        scan_start=scan_start,
        va_to_phys=va_to_phys,
    )
    return _iomem_scan_verdict(name, found, arch, image_delta)


def _iomem_footprint(offsets: Mapping[str, int], width: int, ptr_size: int) -> int:
    """Bytes past a slot that the four root tests read (``end``, ``name``, ``parent``)."""
    return max(
        offsets["end"] + width,
        offsets["name"] + ptr_size,
        offsets["parent"] + ptr_size,
    )


def _read_iomem_window(
    dump: MemoryDump,
    scan_start: int,
    footprint: int,
) -> tuple[bytes | None, str]:
    """The ``2 * _IOMEM_SCAN_RADIUS`` window plus *footprint*, or None and why."""
    need = 2 * _IOMEM_SCAN_RADIUS + footprint
    try:
        return dump.read(scan_start, need), ""
    except Exception:
        return None, IOMEM_SCAN_UNREADABLE_SILENCE.format(need, scan_start)


def _iomem_scan_verdict(
    name: str,
    found: Sequence[int],
    arch: ArchDefinition,
    image_delta: int,
) -> DerivationSource:
    """The single root in *found* as a runtime VA, else a silence saying why not."""
    if not found:
        return DerivationSource(
            name,
            None,
            IOMEM_SCAN_NO_CANDIDATE_SILENCE.format(2 * _IOMEM_SCAN_RADIUS, _IOMEM_ROOT_NAME),
        )
    if len(found) > 1:
        return DerivationSource(
            name,
            None,
            IOMEM_SCAN_AMBIGUOUS_SILENCE.format(
                count=len(found),
                addresses=", ".join(f"{phys:#x}" for phys in found),
            ),
        )
    return DerivationSource(name, arch.mask_pointer(found[0] + image_delta))


def _iomem_root_candidates(
    window: bytes,
    dump: MemoryDump,
    arch: ArchDefinition,
    *,
    offsets: Mapping[str, int],
    footprint: int,
    ptr_size: int,
    bound_fmt: str,
    ptr_fmt: str,
    scan_start: int,
    va_to_phys: Callable[[int], int | None],
) -> list[int]:
    """Every physical slot in *window* that reads as the I/O memory tree's root.

    Split out of `_scan_for_iomem_resource` so the loop that judges bytes is
    separate from the code that decides what a failure means. The four tests
    run cheapest-and-most-selective first: ``end`` rejects essentially every
    slot in a window that is mostly zeroes and mostly ordinary data, and only
    what survives it costs a pointer read, let alone a second `MemoryDump.read`
    to check the name. `_end_field_survivors` applies the ``end`` test to the
    whole window at once; the loop repeats it per survivor, unchanged.
    """
    found: list[int] = []
    for slot in _end_field_survivors(window, offsets["end"], footprint, ptr_size, bound_fmt):
        end = struct.unpack_from(bound_fmt, window, slot + offsets["end"])[0]
        if not _is_all_ones(end) or end.bit_length() < _IOMEM_MIN_END_BITS:
            continue
        if struct.unpack_from(bound_fmt, window, slot + offsets["start"])[0]:
            continue
        if struct.unpack_from(ptr_fmt, window, slot + offsets["parent"])[0]:
            continue
        name_va = struct.unpack_from(ptr_fmt, window, slot + offsets["name"])[0]
        if name_va and _names_iomem_root(dump, arch, va_to_phys, name_va):
            found.append(scan_start + slot)
    return found


def _end_field_survivors(
    window: bytes,
    end_off: int,
    footprint: int,
    ptr_size: int,
    bound_fmt: str,
) -> Iterable[int]:
    """The window's slots, in order, minus those whose ``end`` cannot be a root's.

    Every slot's ``end`` is unpacked in one call and matched against the
    values the root test accepts -- ``2**n - 1`` with ``n`` at least
    :data:`_IOMEM_MIN_END_BITS` -- as `module_ring._kernel_pointer_pairs`
    filters its window. When ``end`` is not one pointer wide the slots'
    fields are not one array, and every slot is returned for the per-slot test.
    """
    slots = range(0, len(window) - footprint + 1, ptr_size)
    width = struct.calcsize(bound_fmt)
    if width != ptr_size or not slots:
        return slots
    ends = struct.unpack_from(f"{bound_fmt[:-1]}{len(slots)}{bound_fmt[-1]}", window, end_off)
    accepted = {(1 << bits) - 1 for bits in range(_IOMEM_MIN_END_BITS, 8 * width + 1)}
    return compress(slots, map(accepted.__contains__, ends))


def _names_iomem_root(
    dump: MemoryDump,
    arch: ArchDefinition,
    va_to_phys: Callable[[int], int | None],
    name_va: int,
) -> bool:
    """Whether *name_va* points at :data:`_IOMEM_ROOT_NAME` (False when unreadable)."""
    name_phys = va_to_phys(arch.mask_pointer(name_va))
    if name_phys is None:
        return False
    try:
        label = dump.read(name_phys, len(_IOMEM_ROOT_NAME))
    except Exception:
        return False
    return bool(label == _IOMEM_ROOT_NAME)


def _recover_iomem_resource(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    *,
    image_delta: int,
    btf_table: BTFTypeTable,
    va_to_phys: Callable[[int], int | None],
    image_window: tuple[int, int] | None,
    symbols: Mapping[str, int] | None,
    reshift: Callable[[int], int],
) -> tuple[int | None, str]:
    """Return the runtime VA of ``iomem_resource``, or None and why it was refused.

    Shaped like `_recover_init_pid_ns` and `_recover_init_user_ns` on purpose:
    every corroborated symbol in this package owns its residency comprehension
    and its `_corroborate` call in one named function, so that
    `synthesize_data_symbols` reads as one line per recovery rather than
    growing a fourth inline copy of the same four lines.

    The derivations are independent in the kernel's own bookkeeping, not
    merely in code path. The ``.data`` scan reads the object's own fields, as
    ``kernel/resource.c`` initialised them and ``setup_arch`` narrowed them;
    the children-up walk (`_iomem_children_derivation`) reads none of those,
    only the back-pointers every top-level child holds -- which is what keeps
    the symbol recoverable when the symbol table is blind (verify mode) or
    simply lacks the name; the symbol table's value comes from kallsyms or
    the ``__ksymtab`` carve and touches no ``struct resource`` at all. Both
    survive ``CONFIG_KALLSYMS=n`` --
    ``iomem_resource`` is ``EXPORT_SYMBOL``ed on all 18 ground-truth profiles,
    so the export table reaches it -- which is what makes the two-source rule
    affordable here and not for `_recover_hardware_anchor_table`.
    """
    root_scan = _scan_for_iomem_resource(
        dump,
        arch,
        init_task_phys,
        image_delta=image_delta,
        btf_table=btf_table,
        va_to_phys=va_to_phys,
    )
    return _corroborate(
        "iomem_resource",
        [
            _only_if_image_resident(source, image_window)
            for source in (
                root_scan,
                _iomem_children_derivation(
                    root_scan,
                    btf_table,
                    _VaReader(dump, arch, va_to_phys, _no_phys_pointer),
                ),
                _published_derivation("iomem_resource", symbols, reshift),
            )
        ],
    )


@dataclass(frozen=True)
class IomemStep:
    """`_recover_iomem_resource` as a registry step (R251).

    Lives beside the function it adapts; `run` calls it by its global name in
    this module at call time, so a patch of it still takes effect. Below the
    walker since W4b: the children-up
    derivation follows the root's top-level children, which are slab or
    memblock allocations in the linear map, and on a CONFIG_RANDOMIZE_MEMORY
    or LA57 kernel only a verified walk reaches them -- so *translator* is the
    walking one. The root scan itself reads the image. Corroborated, unlike
    `idt_table`, because both of its sources survive the regime that motivates
    the recovery: the symbol is `EXPORT_SYMBOL`ed on all 18 ground-truth
    profiles, so `__ksymtab` reaches it even under CONFIG_KALLSYMS=n, and the
    structural scan needs only BTF. Two sources that both speak is the case
    the acceptance rule was written for.
    """

    name: ClassVar[str] = "iomem_resource"
    dump: MemoryDump
    arch: ArchDefinition
    init_task_phys: int
    image_delta: int
    btf_table: BTFTypeTable
    translator: VirtualTranslator
    image_window: tuple[int, int] | None
    symbols: Mapping[str, int] | None
    reshift: Callable[[int], int]

    @classmethod
    def bind(cls, ctx: _Phases) -> IomemStep:
        """Bind through `_iomem_step`, with the walking translator."""
        run = ctx.run
        return _iomem_step(
            run.dump,
            run.arch,
            run.init_task,
            run.btf_table,
            ctx.walking.translator,
            ctx.image.image_window,
            run.symbols,
            run.frame,
        )

    def run(self, out: _Publication) -> None:
        """Corroborate and publish (or refuse) ``iomem_resource``."""
        iomem_va, iomem_refusal = _recover_iomem_resource(
            self.dump,
            self.arch,
            self.init_task_phys,
            image_delta=self.image_delta,
            btf_table=self.btf_table,
            va_to_phys=self.translator.translate,
            image_window=self.image_window,
            symbols=self.symbols,
            reshift=self.reshift,
        )
        if iomem_va is None:
            out.reporter.refuse("iomem_resource", iomem_refusal)
            return
        out.synthesized["iomem_resource"] = out.de_shift(iomem_va)
        logger.debug(
            "iomem_resource=%#x (runtime VA %#x)",
            out.synthesized["iomem_resource"],
            iomem_va,
        )


def _iomem_step(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    btf_table: BTFTypeTable,
    translator: VirtualTranslator,
    image_window: tuple[int, int] | None,
    symbols: Mapping[str, int] | None,
    frame: _KaslrFrame,
) -> IomemStep:
    """Bind `IomemStep` with the walking *translator*, for `IomemStep.bind`."""
    return IomemStep(
        dump,
        arch,
        init_task.phys,
        init_task.va_to_pa_delta,
        btf_table,
        translator,
        image_window,
        symbols,
        frame.reshift,
    )
