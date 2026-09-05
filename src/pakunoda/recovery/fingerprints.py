"""Recover statically allocated function-pointer tables by their contents.

`CONFIG_KALLSYMS_ALL=n` strips *data* symbols and keeps *text* symbols, and
that asymmetry is the entire mechanism here.  `socket_file_ops` is absent
from such a kernel's symbol table while `sock_read_iter`, `sock_poll`,
`sock_close` and the rest of what it points at are all present by name.  So
the table is identified by the one thing that did survive: the set of
functions it holds.

Three sources meet, and each supplies exactly what it is authoritative for.
BTF gives the byte offset of every member of the struct.  The dump's own
kallsyms gives the address each member must contain.  The dump's bytes say
where a region matching that description actually sits.  Nothing here is
tuned, and there is no threshold over a similarity score -- a member either
holds the address of the function it is named for, or it does not.

The signatures are data.  A member's *name* is the definition; its address
comes from the dump, and a member whose symbol this kernel does not export
drops out of the signature rather than failing it, which is what makes one
table entry span the kernel versions that added and removed members.
"""

from __future__ import annotations

import logging
import struct as _struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.arch.base import ScanRegion
from pakunoda.init_task import btf_member_offset

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

    from pakunoda.arch.base import ArchDefinition
    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.parsers.btf.parser import BTFTypeTable

logger = logging.getLogger(__name__)

#: How far past ``_etext`` the anchor search reaches.
#:
#: The tables live in the read-only data that follows the kernel's text, so
#: the window is bounded below by ``_etext`` and above by a span, never by
#: ``_end``: no ``CONFIG_KALLSYMS_ALL=n`` kernel in the corpus carries ``_end``,
#: ``_text`` or ``__bss_start``, and the highest recovered *text* symbol sits
#: below the data this searches for, so it is not a ceiling either.  32 MiB is
#: comfortably more than the distance measured on the dump that motivated this
#: (``socket_file_ops`` at ``_etext + 0x131f80``, about 1.25 MiB) and small
#: enough that the search costs ~0.03 s rather than the ~14 s a whole-dump scan
#: measures on the same image.
#:
#: Deliberately not on `ArchDefinition`, even though `kernel_image_va_range`
#: sits there and answers a superficially similar question. That method
#: describes the architecture's *virtual layout* -- and on AArch64 its reach is
#: a documented stopgap guess. This bound describes the kernel's *linker
#: script*:
#: `.rodata` follows `.text`, on every Linux port, within a few megabytes. A
#: constant is the right shape for a fact that does not vary by architecture,
#: and inheriting a guess would make the window's soundness depend on it.
TABLE_SEARCH_SPAN: int = 32 * 1024 * 1024

#: The span as the refusal messages spell it, so retuning the constant cannot
#: leave the text describing a window that no longer exists.
_SPAN_MIB = TABLE_SEARCH_SPAN // (1024 * 1024)

#: Anchor hits past which the search is treated as inconclusive.
#:
#: A unique hit is the evidence, so saturating this cap is not a reason to
#: examine the first N -- it means the anchor address is not the rare value the
#: method assumes and the next anchor should be tried instead.
_MAX_ANCHOR_HITS: int = 64

#: Recorded when ``_etext`` is missing, or the window past it is not a linear
#: image of one physical range.
#:
#: Both halves matter.  Without ``_etext`` there is no lower bound and the only
#: alternative is a whole-dump scan the timing budget cannot absorb.  Without
#: linearity the arithmetic that turns a physical hit back into a virtual
#: address is wrong, and a wrong address here would be indistinguishable from a
#: right one downstream.
FINGERPRINT_NO_WINDOW_WARNING = (
    "'{}' was not looked for: the kernel-image search window could not be "
    "established. '_etext' is absent from the recovered symbol table, or the "
    f"{_SPAN_MIB} MiB past it is not a linear image of a single physical "
    "range, so there is no bounded region to fingerprint and a whole-dump "
    "scan is refused."
)

#: Recorded when too few members of the signature could be resolved to be worth
#: searching for.
#:
#: This is the version-tolerance mechanism reporting that it tolerated too
#: much: members drop out when BTF does not describe them or when the kernel
#: does not export the function they name, and below the threshold the survivors
#: no longer distinguish this table from any other of the same type.
FINGERPRINT_UNDERDETERMINED_WARNING = (
    "'{}' was not looked for: only {} of its {} signature members resolved to "
    "both a BTF offset and a known symbol address, which is under the {} "
    "required to identify the table. Guessing from fewer would name whichever "
    "'{}' instance happened to match first."
)

#: Recorded when the search ran and no candidate agreed well enough.
FINGERPRINT_NO_MATCH_WARNING = (
    "'{}' was withheld, not merely absent: the {} resolved signature members "
    f"were searched for across the {_SPAN_MIB} MiB past '_etext' and no "
    "candidate table carried at least {} of them. Emitting the best partial "
    "match would put an unverified address under a well-known symbol's name."
)

#: Recorded when more than one candidate cleared the threshold.
#:
#: Uniqueness is not a tie-break, it is half the evidence: the signature says
#: what the table contains, and the window says there is only one such thing.
#: Two survivors mean the second half failed, and picking between them by
#: address order is exactly the accident that made the ``modules`` scan select
#: a decoy for months.
FINGERPRINT_AMBIGUOUS_WARNING = (
    "'{}' was withheld, not merely absent: {} distinct candidates in the "
    "window each carried at least {} signature members, anchored on '{}'. "
    "A signature that matches twice has not identified anything."
)


#: A `MemberSignature.symbols` of this value requires the slot to be NULL.
#:
#: Emptiness is the natural spelling: a member the table leaves unset points at
#: no function, so it names no symbol. What a NULL slot contributes is weaker
#: than a named one -- zero is not a rare value -- so it corroborates a match
#: and never anchors one.
EXPECT_NULL: tuple[str, ...] = ()


@dataclass(frozen=True)
class MemberSignature:
    """One slot of a function-pointer table, named by what it must point at.

    *symbols* holds the acceptable names in preference order, so a member whose
    implementation was renamed across kernel versions stays one entry, and
    :data:`EXPECT_NULL` requires the slot to be empty. A member that resolves to
    nothing drops out of the signature instead of failing it.
    """

    member: str
    symbols: tuple[str, ...]
    is_anchor: bool = False


@dataclass(frozen=True)
class TableSignature:
    """A statically allocated table, defined by the functions it holds.

    *min_agreeing* counts the anchor itself, since the anchor is one of the
    members and is what the search matched on. Six therefore asks for five
    corroborating members beyond the one that located the candidate.
    """

    symbol: str
    struct_type: str
    members: tuple[MemberSignature, ...]
    min_agreeing: int = 6

    def __post_init__(self) -> None:
        """Reject a signature whose anchor carries no address to search for.

        Anchoring on :data:`EXPECT_NULL` would pack eight zero bytes and find
        every empty slot in the window, so the mistake has to fail at
        definition time rather than at scan time on a dump nobody is watching.
        """
        if any(m.is_anchor and not m.symbols for m in self.members):
            raise ValueError(f"{self.symbol}: a NULL member cannot be an anchor")


@dataclass(frozen=True)
class _Slot:
    """A signature member resolved against this dump: where, and what."""

    member: str
    offset: int
    expected_va: int
    is_anchor: bool


@dataclass(frozen=True)
class _Window:
    """A virtual range known to be a linear image of one physical range."""

    va_start: int
    phys_start: int
    span: int

    def va_of(self, phys: int) -> int:
        """Return the virtual address the physical address *phys* is mapped at."""
        return self.va_start + (phys - self.phys_start)


# ---------------------------------------------------------------------------
# Signature definitions -- the data this module exists to interpret
# ---------------------------------------------------------------------------

#: ``struct file_operations socket_file_ops``, from ``net/socket.c``.
#:
#: Every member here points at a function private to the socket layer, which is
#: what gives the signature its discriminating power: a table that holds
#: ``sock_read_iter`` *and* ``sock_poll`` *and* ``sock_close`` at the offsets
#: BTF assigns them is the socket file_operations and nothing else.
#:
#: Two members of the real struct are deliberately absent. ``llseek`` reads as
#: NULL on the kernel this was measured against, and ``splice_write`` holds
#: ``generic_splice_sendpage``, which a dozen unrelated tables also hold -- it
#: would corroborate a match without ever distinguishing one. ``sendpage``
#: stays because it is socket-specific where it exists, and disappears by
#: itself on 6.5 and later, where the member was removed: that is the
#: drop-out rule doing its job rather than a version check.
SOCKET_FILE_OPS = TableSignature(
    symbol="socket_file_ops",
    struct_type="file_operations",
    members=(
        MemberSignature("read_iter", ("sock_read_iter",), is_anchor=True),
        MemberSignature("write_iter", ("sock_write_iter",), is_anchor=True),
        MemberSignature("poll", ("sock_poll",), is_anchor=True),
        MemberSignature("release", ("sock_close",), is_anchor=True),
        MemberSignature("unlocked_ioctl", ("sock_ioctl",)),
        MemberSignature("compat_ioctl", ("compat_sock_ioctl",)),
        MemberSignature("mmap", ("sock_mmap",)),
        MemberSignature("fasync", ("sock_fasync",)),
        MemberSignature("sendpage", ("sock_sendpage",)),
        MemberSignature("splice_read", ("sock_splice_read",)),
        MemberSignature("show_fdinfo", ("sock_show_fdinfo",)),
    ),
)

#: ``struct dentry_operations sockfs_dentry_operations``, from ``net/socket.c``.
#:
#: Volatility's ``linux.sockstat`` and ``linux.netstat`` read this symbol
#: immediately after ``socket_file_ops`` -- a file is a socket if its ``f_op``
#: is either -- so recovering only the first moves the failure rather than
#: fixing it. Measured on ``debian-12_6.1.0-28-arm64``: with ``socket_file_ops``
#: supplied, ``sockstat`` still aborted with
#: ``Unknown symbol: sockfs_dentry_operations``.
#:
#: The shape is the opposite of ``socket_file_ops`` and the evidence has to
#: come from somewhere else. The kernel sets exactly one member, ``d_dname``,
#: and leaves the other twelve NULL, so there is no set of function names to
#: match. What identifies it instead is that ``sockfs_dname`` is a *file-static*
#: function whose address the kernel stores in precisely one place -- measured,
#: one hit in the 32 MiB window -- surrounded by 120 bytes that read as an
#: otherwise-empty ``dentry_operations``.
#:
#: ``min_agreeing`` is 8 rather than the default 6 because NULL slots are
#: individually weak evidence, and rather than 13 because the member set drifts:
#: ``d_init`` and ``d_real`` only appear in 4.6 and later, and requiring every
#: member would turn an older kernel's reproduction into a silent abstention.
SOCKFS_DENTRY_OPERATIONS = TableSignature(
    symbol="sockfs_dentry_operations",
    struct_type="dentry_operations",
    members=(
        MemberSignature("d_dname", ("sockfs_dname",), is_anchor=True),
        MemberSignature("d_revalidate", EXPECT_NULL),
        MemberSignature("d_weak_revalidate", EXPECT_NULL),
        MemberSignature("d_hash", EXPECT_NULL),
        MemberSignature("d_compare", EXPECT_NULL),
        MemberSignature("d_delete", EXPECT_NULL),
        MemberSignature("d_init", EXPECT_NULL),
        MemberSignature("d_release", EXPECT_NULL),
        MemberSignature("d_prune", EXPECT_NULL),
        MemberSignature("d_iput", EXPECT_NULL),
        MemberSignature("d_automount", EXPECT_NULL),
        MemberSignature("d_manage", EXPECT_NULL),
        MemberSignature("d_real", EXPECT_NULL),
    ),
    min_agreeing=8,
)

#: The tables this module knows how to recover.
#:
#: Adding a target is adding an entry, within the boundary this module actually
#: draws: a pointer-width table, whose members are known function addresses or
#: NULL, living in the window past ``_etext``. A target outside that -- a table
#: of small integers, or one in a region the kernel image does not map linearly
#: -- needs `_search_window` or `_count_agreeing` widened, not a new row. Stated
#: because the alternative is discovering it after committing to the shape.
TABLE_SIGNATURES: tuple[TableSignature, ...] = (
    SOCKET_FILE_OPS,
    SOCKFS_DENTRY_OPERATIONS,
)


# ---------------------------------------------------------------------------
# Recovery
# ---------------------------------------------------------------------------


def recover_table_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    *,
    symbols: Mapping[str, int],
    kaslr_shift: int,
    btf_table: BTFTypeTable,
    va_to_phys: Callable[[int], int | None],
    signatures: Sequence[TableSignature] = TABLE_SIGNATURES,
) -> tuple[dict[str, int], dict[str, str]]:
    """Recover each signature's table address from the dump's own bytes.

    *symbols* are de-shifted link-frame addresses, as every caller downstream
    of `deshift_and_report` holds them; the returned addresses are **runtime**
    VAs, matching `_recover_modules` so the one caller de-shifts once.

    Returns the recovered addresses and, keyed by the same symbol names, the
    reason each absent one was refused. A symbol never appears in both.
    """
    window = _search_window(symbols, arch, kaslr_shift, va_to_phys)
    if window is None:
        return {}, {
            sig.symbol: FINGERPRINT_NO_WINDOW_WARNING.format(sig.symbol)
            for sig in signatures
        }

    recovered: dict[str, int] = {}
    refusals: dict[str, str] = {}
    for sig in signatures:
        slots = _resolve_slots(sig, btf_table, symbols, arch, kaslr_shift)
        found, refusal = _match_signature(
            sig, slots, dump, arch, window, va_to_phys,
        )
        if found is None:
            refusals[sig.symbol] = refusal
        else:
            recovered[sig.symbol] = found
    return recovered, refusals


def _match_signature(
    sig: TableSignature,
    slots: tuple[_Slot, ...],
    dump: MemoryDump,
    arch: ArchDefinition,
    window: _Window,
    va_to_phys: Callable[[int], int | None],
) -> tuple[int | None, str]:
    """Return the table's runtime VA, or None and the reason it was refused."""
    anchors = tuple(slot for slot in slots if slot.is_anchor)
    if len(slots) < sig.min_agreeing or not anchors:
        return None, FINGERPRINT_UNDERDETERMINED_WARNING.format(
            sig.symbol, len(slots), len(sig.members),
            sig.min_agreeing, sig.struct_type,
        )

    for anchor in anchors:
        hits = _anchor_hits(dump, arch, window, anchor)
        passing = [
            base for base in hits
            if _count_agreeing(dump, arch, slots, base, va_to_phys) >= sig.min_agreeing
        ]
        if len(passing) == 1:
            logger.debug(
                "%s fingerprinted at runtime VA %#x via '%s'",
                sig.symbol, passing[0], anchor.member,
            )
            return passing[0], ""
        if passing:
            return None, FINGERPRINT_AMBIGUOUS_WARNING.format(
                sig.symbol, len(passing), sig.min_agreeing, anchor.member,
            )
    return None, FINGERPRINT_NO_MATCH_WARNING.format(
        sig.symbol, len(slots), sig.min_agreeing,
    )


def _resolve_slots(
    sig: TableSignature,
    btf_table: BTFTypeTable,
    symbols: Mapping[str, int],
    arch: ArchDefinition,
    kaslr_shift: int,
) -> tuple[_Slot, ...]:
    """Resolve each member to a BTF offset and the runtime address it must hold.

    A member survives only when both halves are known, so a struct BTF does not
    describe and a function this kernel did not export fail the same way: the
    member leaves the signature instead of poisoning it with a slot nothing can
    match.
    """
    slots: list[_Slot] = []
    for member in sig.members:
        offset = btf_member_offset(btf_table, sig.struct_type, member.member)
        expected = _expected_value(member, symbols, arch, kaslr_shift)
        if offset is None or expected is None:
            continue
        slots.append(_Slot(
            member=member.member,
            offset=offset,
            expected_va=expected,
            is_anchor=member.is_anchor,
        ))
    return tuple(slots)


def _expected_value(
    member: MemberSignature,
    symbols: Mapping[str, int],
    arch: ArchDefinition,
    kaslr_shift: int,
) -> int | None:
    """Return what *member* must contain at runtime, or None to drop it.

    Zero is a value here and not an absence, which is why this returns None
    rather than a falsy default: a member declared :data:`EXPECT_NULL` is
    checked, while one whose function this kernel does not export is skipped.
    """
    if not member.symbols:
        return 0
    link_va = next((symbols[n] for n in member.symbols if n in symbols), None)
    return None if link_va is None else arch.reshift_va(link_va, kaslr_shift)


def _search_window(
    symbols: Mapping[str, int],
    arch: ArchDefinition,
    kaslr_shift: int,
    va_to_phys: Callable[[int], int | None],
) -> _Window | None:
    """Build the ``[_etext, _etext + span)`` window, or None if it is not sound.

    The linearity check is what licenses `_Window.va_of`: the kernel-image
    mapping is a fixed delta, so translating both ends and requiring the
    physical distance to equal the virtual one proves the region is one
    contiguous image rather than something a page-table walk stitched together.
    """
    etext = symbols.get("_etext")
    if etext is None:
        return None
    va_start = arch.reshift_va(etext, kaslr_shift)
    phys_start = va_to_phys(va_start)
    phys_last = va_to_phys(va_start + TABLE_SEARCH_SPAN - 1)
    if phys_start is None or phys_last is None:
        return None
    if phys_last - phys_start != TABLE_SEARCH_SPAN - 1:
        return None
    return _Window(va_start=va_start, phys_start=phys_start, span=TABLE_SEARCH_SPAN)


def _anchor_hits(
    dump: MemoryDump,
    arch: ArchDefinition,
    window: _Window,
    anchor: _Slot,
) -> list[int]:
    """Return candidate table base VAs by finding *anchor*'s address verbatim.

    Searching for one packed pointer rather than scoring every aligned slot is
    what keeps this at hundredths of a second: `bytes.find` runs in C over the
    window, where reading thirteen pointers at each of two million positions is
    tens of seconds of pure Python and numpy is deliberately not a runtime
    dependency.
    """
    region = ScanRegion(
        start=window.phys_start,
        end=window.phys_start + window.span,
        alignment=arch.pointer_size,
        description="kernel-image function-pointer table window",
    )
    packed = _struct.pack(arch.pointer_format, anchor.expected_va)
    hits = dump.scan_pattern(packed, [region], max_results=_MAX_ANCHOR_HITS)
    if len(hits) >= _MAX_ANCHOR_HITS:
        logger.debug("anchor '%s' saturated the hit cap; not a rare value", anchor.member)
        return []
    return [window.va_of(phys) - anchor.offset for phys in hits]


def _count_agreeing(
    dump: MemoryDump,
    arch: ArchDefinition,
    slots: tuple[_Slot, ...],
    base_va: int,
    va_to_phys: Callable[[int], int | None],
) -> int:
    """Count the members of the signature that a table at *base_va* carries.

    An unreadable slot counts as disagreement, not as an abstention, because a
    table straddling the end of a mapped range is not the table being looked
    for.

    The words are read raw rather than through the pointer validator the sibling
    scans use, because here zero is an expected value: a validator that rejects
    NULL would score every `EXPECT_NULL` member as a disagreement.
    """
    agreeing = 0
    for slot in slots:
        phys = va_to_phys(base_va + slot.offset)
        if phys is not None and _read_word(dump, arch, phys) == slot.expected_va:
            agreeing += 1
    return agreeing


def _read_word(dump: MemoryDump, arch: ArchDefinition, phys: int) -> int | None:
    """Read one pointer-width word at *phys*, or None if it cannot be read."""
    try:
        return int(_struct.unpack(
            arch.pointer_format, dump.read(phys, arch.pointer_size),
        )[0])
    except Exception:
        return None
