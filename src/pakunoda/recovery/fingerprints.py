"""Recover statically allocated function-pointer tables by their contents.

`CONFIG_KALLSYMS_ALL=n` strips *data* symbols and keeps *text* symbols:
`socket_file_ops` is absent while `sock_read_iter`, `sock_poll` and the rest of
what it points at are present.  So the table is identified by the set of
functions it holds.

BTF gives the byte offset of every member, the dump's kallsyms gives the
address each member must contain, and the dump's bytes say where a region
matching that description sits.  There is no similarity score: a member either
holds the address of the function it is named for or it does not, and a table
must carry enough such members and be found exactly once.

The signatures are data.  A member whose symbol this kernel does not export
drops out of the signature rather than failing it, so one entry spans the
kernel versions that added and removed members.

A `TableSignature` is a struct, so BTF assigns the offsets.  An `ArraySignature`
is a pointer array indexed by a published ABI number (``sys_call_table``), so
the offset is arithmetic and no BTF is needed.  Everything after resolving a
slot, uniqueness included, is shared.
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
#: The tables live in the read-only data that follows the kernel's text, so the
#: window starts at ``_etext`` and spans this far, cut at ``_end`` when that is
#: known (`_image_data_span`). 32 MiB is far more than the largest distance seen
#: (3.3 MiB, 6.8.5-301.fc40.aarch64; measurement ``etext_to_socket_file_ops``)
#: and keeps the search cheap. It is a constant, not an
#: `ArchDefinition` property, because ``.rodata`` following ``.text`` is a
#: linker-script fact on every Linux port.
TABLE_SEARCH_SPAN: int = 32 * 1024 * 1024

#: The span as the refusal messages spell it, derived so the two cannot drift.
_SPAN_MIB = TABLE_SEARCH_SPAN // (1024 * 1024)

#: Anchor hits past which the search is treated as inconclusive: the anchor
#: address is not the rare value the method assumes, so the next anchor is tried.
_MAX_ANCHOR_HITS: int = 64

#: Recorded when ``_etext`` is missing, or the window past it is not a linear
#: image of one physical range. Without linearity the physical-to-virtual
#: arithmetic for a hit would be wrong, undetectably so downstream.
FINGERPRINT_NO_WINDOW_WARNING = (
    "'{}' was not looked for: the kernel-image search window could not be "
    "established. '_etext' is absent from the recovered symbol table, or the "
    f"{_SPAN_MIB} MiB past it is not a linear image of a single physical "
    "range, so there is no bounded region to fingerprint and a whole-dump "
    "scan is refused."
)

#: Recorded when too few members resolved to be worth searching for: below the
#: threshold the survivors cannot distinguish this table from another of the
#: same type.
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

#: Recorded when more than one candidate cleared the threshold. Uniqueness is
#: half the evidence, so two survivors are refused rather than picked between.
FINGERPRINT_AMBIGUOUS_WARNING = (
    "'{}' was withheld, not merely absent: {} distinct candidates in the "
    "window each carried at least {} signature members, anchored on '{}'. "
    "A signature that matches twice has not identified anything."
)


#: Recorded when no ABI row resolves enough entries. Rows are chosen by which
#: entries resolve, not by architecture, so this means the symbol table names
#: too few syscall handlers, not that the ABI was guessed wrong.
FINGERPRINT_NO_ABI_WARNING = (
    "'{}' was not looked for: none of the {} known syscall-number layouts "
    "resolved enough entries to search on. The best of them matched {} "
    "exported handler names, under the {} required. The kernel's symbol table "
    "names too few system calls to identify the array by its contents."
)

#: Recorded when the array's entries were searched for and nothing carried them.
FINGERPRINT_ARRAY_NO_MATCH_WARNING = (
    "'{}' was withheld, not merely absent: the {} resolved entries were "
    f"searched for across the {_SPAN_MIB} MiB past '_etext' and no candidate "
    "array carried at least {} of them at their ABI indices. Emitting the best "
    "partial match would put an unverified address under a well-known "
    "symbol's name."
)

#: Recorded when more than one candidate array cleared the threshold. Handler
#: addresses also appear in ftrace metadata beside the table, so only agreement
#: at the ABI's offsets, found exactly once, identifies the array.
FINGERPRINT_ARRAY_AMBIGUOUS_WARNING = (
    "'{}' was withheld, not merely absent: {} distinct candidates in the "
    "window each carried at least {} entries at their ABI indices, anchored "
    "on '{}'. A signature that matches twice has not identified anything."
)


#: A `MemberSignature.symbols` of this value requires the slot to be NULL. Zero
#: is not a rare value, so a NULL slot corroborates a match and never anchors one.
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
        """Reject a NULL anchor, which would match every empty slot in the window."""
        if any(m.is_anchor and not m.symbols for m in self.members):
            raise ValueError(f"{self.symbol}: a NULL member cannot be an anchor")


@dataclass(frozen=True)
class EntrySignature:
    """One slot of a pointer array, named by its ABI index and its contents.

    *index* is a published system-call number, frozen by the userspace ABI and
    so as stable a slot name as a struct member name. *symbols* holds the
    acceptable names in preference order, e.g. ``__x64_sys_read`` (4.17+, the
    pt_regs wrappers) then bare ``sys_read``.
    """

    index: int
    symbols: tuple[str, ...]
    is_anchor: bool = False


@dataclass(frozen=True)
class SiblingDiscriminator:
    """Slots that tell the native array from a sibling ABI's array of its numbering.

    x86_64's ``x32_sys_call_table`` shares the native numbering for most calls
    and so matches every signature entry, but it points the slots of calls x32
    renumbers (``ioctl``, ``readv`` at 512+) at the not-implemented stub.
    *indices* are those native-only slots and *stub_symbols* the stub's
    spellings, any of which counts. The native array is the one candidate whose
    every native-only slot holds something else.
    """

    indices: tuple[int, ...]
    stub_symbols: tuple[str, ...]

    def __post_init__(self) -> None:
        """Reject a discriminator that could never exclude anything."""
        if not self.indices or not self.stub_symbols:
            raise ValueError("a sibling discriminator needs slots and a stub")
        if any(index < 0 for index in self.indices):
            raise ValueError("a native-only index cannot be negative")


@dataclass(frozen=True)
class ArraySignature:
    """A statically allocated pointer array, defined by what its indices hold.

    Only the base address is recovered; the length is not modelled because
    Volatility derives the table's size itself (``dwarf2json`` emits a
    ``count`` of zero).

    *sibling* is consulted only when more than one candidate clears the
    threshold; see `SiblingDiscriminator`.
    """

    symbol: str
    entries: tuple[EntrySignature, ...]
    min_agreeing: int = 8
    sibling: SiblingDiscriminator | None = None

    def __post_init__(self) -> None:
        """Reject a signature that cannot be searched for or would be trusted wrongly.

        An entry must name its handler: unnamed slots would match the shared
        ``sys_ni_syscall`` stub and corroborate nothing. A negative index would
        read behind the base.
        """
        if not any(entry.is_anchor for entry in self.entries):
            raise ValueError(f"{self.symbol}: no anchor to search on")
        if any(not entry.symbols for entry in self.entries):
            raise ValueError(f"{self.symbol}: an entry must name what it holds")
        if any(entry.index < 0 for entry in self.entries):
            raise ValueError(f"{self.symbol}: an entry index cannot be negative")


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
#: Every member points at a function private to the socket layer, so a table
#: holding them at the BTF offsets is the socket file_operations and nothing
#: else. ``llseek`` is omitted (NULL), as is ``splice_write``, whose
#: ``generic_splice_sendpage`` many unrelated tables share. ``sendpage`` drops
#: out by itself on 6.5 and later, where the member was removed.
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
#: Volatility's ``linux.sockstat`` and ``linux.netstat`` read it right after
#: ``socket_file_ops`` (a file is a socket if its ``f_op`` is either). Only
#: ``d_dname`` is set; ``sockfs_dname`` is file-static, so its address is stored
#: in essentially one place, and the other twelve members must read NULL.
#: ``min_agreeing`` is 8: NULL slots are weak evidence, yet ``d_init`` and
#: ``d_real`` only appear in 4.6 and later, so requiring all 13 is too strict.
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
#: A new target is a new entry only if it is a pointer-width table of known
#: function addresses or NULLs in the window past ``_etext``; anything else
#: needs `_search_window` or `_count_agreeing` widened. Arrays use
#: `ARRAY_SIGNATURES`.
TABLE_SIGNATURES: tuple[TableSignature, ...] = (
    SOCKET_FILE_OPS,
    SOCKFS_DENTRY_OPERATIONS,
)


def _syscall(
    prefix: str,
    index: int,
    name: str,
    *,
    is_anchor: bool = False,
) -> EntrySignature:
    """Name the handler at ABI *index*, in both the wrapped and bare spellings.

    4.17 renamed ``sys_read`` to ``__x64_sys_read`` (``__arm64_sys_read`` on
    aarch64) with the pt_regs wrappers; both keep one row spanning that change.
    """
    return EntrySignature(
        index=index,
        symbols=(f"{prefix}{name}", f"sys_{name}"),
        is_anchor=is_anchor,
    )


#: ``sys_call_table`` as x86_64 numbers it, from ``arch/x86/entry/syscalls``.
#:
#: ``linux.check_syscall`` requires this symbol, which ``CONFIG_KALLSYMS_ALL=n``
#: strips while keeping the handlers it points at. System-call numbers are fixed
#: by the ABI, so the indices cannot drift. Eight of twelve entries are required,
#: since a kernel built without a syscall does not export its handler; the four
#: anchors are the lowest-numbered calls. Since 6.9 (backported to 5.15.154,
#: 6.1.85, 6.6.26, 6.8.5) dispatch uses the ``x64_sys_call`` switch, but the
#: array is still emitted (``kernel/trace/trace_syscalls.c`` reads it).
#:
#: A ``CONFIG_X86_X32`` kernel's ``x32_sys_call_table`` matches all twelve
#: entries too; its slots 13, 15, 16, 19, 20, 59 and 101 (``rt_sigaction``,
#: ``rt_sigreturn``, ``ioctl``, ``readv``, ``writev``, ``execve``, ``ptrace``,
#: native-only in ``syscall_64.tbl``) hold ``__x64_sys_ni_syscall`` where the
#: native table holds real handlers. ``ia32_sys_call_table`` cannot tie: its
#: index 0 is ``restart_syscall``, so the ``read`` anchor never lands on it.
X86_64_NATIVE_ONLY_SLOTS = SiblingDiscriminator(
    indices=(13, 15, 16, 19, 20, 59, 101),
    stub_symbols=("__x64_sys_ni_syscall", "sys_ni_syscall"),
)

SYS_CALL_TABLE_X86_64 = ArraySignature(
    symbol="sys_call_table",
    entries=(
        _syscall("__x64_sys_", 0, "read", is_anchor=True),
        _syscall("__x64_sys_", 1, "write", is_anchor=True),
        _syscall("__x64_sys_", 2, "open", is_anchor=True),
        _syscall("__x64_sys_", 3, "close", is_anchor=True),
        _syscall("__x64_sys_", 4, "newstat"),
        _syscall("__x64_sys_", 9, "mmap"),
        _syscall("__x64_sys_", 10, "mprotect"),
        _syscall("__x64_sys_", 11, "munmap"),
        _syscall("__x64_sys_", 39, "getpid"),
        _syscall("__x64_sys_", 57, "fork"),
        _syscall("__x64_sys_", 60, "exit"),
        _syscall("__x64_sys_", 62, "kill"),
    ),
    sibling=X86_64_NATIVE_ONLY_SLOTS,
)

#: ``sys_call_table`` as aarch64 numbers it, from ``asm-generic/unistd.h``.
#:
#: A separate row because the numbering is the signature: in the generic table
#: ``read`` is 63 and there is no ``fork``, so ``clone`` and ``openat`` stand in.
SYS_CALL_TABLE_AARCH64 = ArraySignature(
    symbol="sys_call_table",
    entries=(
        _syscall("__arm64_sys_", 56, "openat", is_anchor=True),
        _syscall("__arm64_sys_", 57, "close", is_anchor=True),
        _syscall("__arm64_sys_", 62, "lseek"),
        _syscall("__arm64_sys_", 63, "read", is_anchor=True),
        _syscall("__arm64_sys_", 64, "write", is_anchor=True),
        _syscall("__arm64_sys_", 93, "exit"),
        _syscall("__arm64_sys_", 129, "kill"),
        _syscall("__arm64_sys_", 172, "getpid"),
        _syscall("__arm64_sys_", 215, "munmap"),
        _syscall("__arm64_sys_", 220, "clone"),
        _syscall("__arm64_sys_", 222, "mmap"),
        _syscall("__arm64_sys_", 226, "mprotect"),
    ),
)

#: The pointer arrays this module knows how to recover.
#:
#: Rows sharing a ``symbol`` are competing ABI layouts for one array:
#: `recover_array_symbols` searches every row that resolves and requires the
#: group to agree on one base, so a new architecture is a new row.
ARRAY_SIGNATURES: tuple[ArraySignature, ...] = (
    SYS_CALL_TABLE_X86_64,
    SYS_CALL_TABLE_AARCH64,
)

#: The symbol names `recover_array_symbols` can supply. A set, because rows map
#: many-to-one onto names.
ARRAY_SIGNATURE_SYMBOLS: frozenset[str] = frozenset(
    signature.symbol for signature in ARRAY_SIGNATURES
)


def slot_set(spec: str) -> frozenset[int]:
    """``"134,177-178"`` as ``{134, 177, 178}``: slot lists, written compactly."""
    slots: set[int] = set()
    for part in spec.split(","):
        low, _, high = part.partition("-")
        slots.update(range(int(low), int(high or low) + 1))
    return frozenset(slots)


@dataclass(frozen=True)
class PinnedSlots:
    """System-call slots no kernel at or above *since* assigns."""

    since: tuple[int, int]
    slots: frozenset[int]


@dataclass(frozen=True)
class NeverAssignedSignature:
    """A system-call array recognised without a single handler name.

    For a kernel that exports no ``__x64_sys_*``/``__arm64_sys_*`` at all
    (``CONFIG_KALLSYMS=n``) what survives is the ABI's *holes*: a never-assigned
    or retired number holds the not-implemented stub, so a table is one value N
    standing in all those slots, N returning ``-ENOSYS``, and every other slot
    holding distinct text.

    *generations* are cumulative, each adding the slots retired by its
    ``since`` release; below the first one's ``since`` (the floor) the
    signature abstains. *native_only* slots must **not** hold N (the x32-twin
    discriminator). *stub_return* is what N must return (``-ENOSYS``, 38 on
    asm-generic and x86).

    *optional* marks a table a kernel may lack (``CONFIG_IA32_EMULATION``,
    ``CONFIG_X86_X32_ABI``, or the 6.9 switch dispatch backported to 5.15.y,
    6.1.y, 6.6.y and 6.8.y): it neither opens the name-free route nor files a
    refusal when absent, and is published only on a unique match. *max_slots*
    bounds a table whose size the ABI fixes, so an adjacent text-pointer array
    is not read as part of it. *word_bytes* restricts a row to kernels of that
    pointer width; None lets every width score it.
    """

    symbol: str
    generations: tuple[PinnedSlots, ...]
    stub_return: int
    native_only: tuple[int, ...] = ()
    optional: bool = False
    max_slots: int | None = None
    word_bytes: int | None = None

    def __post_init__(self) -> None:
        """Reject a row with no floor, unordered generations, or a pinned native slot."""
        if not self.generations:
            raise ValueError(f"{self.symbol}: a never-assigned row needs a floor")
        releases = [generation.since for generation in self.generations]
        if releases != sorted(releases):
            raise ValueError(f"{self.symbol}: generations must ascend by release")
        if set(self.native_only) & self.pinned_at(releases[-1]):
            raise ValueError(f"{self.symbol}: a native-only slot cannot be pinned")

    @property
    def floor(self) -> tuple[int, int]:
        """The lowest release the pinned slots are known for."""
        return self.generations[0].since

    def pinned_at(self, release: tuple[int, int]) -> frozenset[int]:
        """The slots pinned to the stub on *release*; empty below the floor."""
        pinned: frozenset[int] = frozenset()
        for generation in self.generations:
            if release >= generation.since:
                pinned |= generation.slots
        return pinned

    def fits(self, word_bytes: int) -> bool:
        """Whether the row may score a kernel whose pointers are *word_bytes* wide."""
        return self.word_bytes in (None, word_bytes)


def never_assigned_rows(*rows: NeverAssignedSignature) -> tuple[NeverAssignedSignature, ...]:
    """*rows* as a table, refused when one symbol's rows disagree on *optional*.

    Whether a symbol's miss is filed is a property of the symbol, so every row
    naming it must say the same.
    """
    flags: dict[str, bool] = {}
    for row in rows:
        if flags.setdefault(row.symbol, row.optional) != row.optional:
            raise ValueError(f"{row.symbol}: its never-assigned rows disagree on optional")
    return rows


#: x86_64 ``sys_call_table``'s never-assigned slots, derived by
#: ``experiments/derive_ni_slots.py`` from 5.4 to 6.11 kernels: 156
#: (``_sysctl``) retired in 5.10 and 212 (``lookup_dcookie``) in 6.8. Slot 335
#: is omitted: it is the stub up to 6.10 and a real handler on 6.11. The x32
#: twin also holds the stub in these slots, which the native-only slots reject.
NI_SYS_CALL_TABLE_X86_64 = NeverAssignedSignature(
    symbol="sys_call_table",
    generations=(
        PinnedSlots((5, 4), slot_set("134,174,177-178,180-185,205,211,214-215,236,336-423")),
        PinnedSlots((5, 10), slot_set("156")),
        PinnedSlots((6, 8), slot_set("212")),
    ),
    stub_return=-38,
    native_only=X86_64_NATIVE_ONLY_SLOTS.indices,
)

#: aarch64 ``sys_call_table``'s never-assigned slots from 5.15, plus 18
#: (``lookup_dcookie``) from 6.8. ``compat_sys_call_table`` holds the same stub
#: in only a handful of them.
NI_SYS_CALL_TABLE_AARCH64 = NeverAssignedSignature(
    symbol="sys_call_table",
    generations=(
        PinnedSlots((5, 15), slot_set("42,244-259,295-423")),
        PinnedSlots((6, 8), slot_set("18")),
    ),
    stub_return=-38,
)

#: x86_64 ``ia32_sys_call_table`` (``CONFIG_IA32_EMULATION``), the compat table
#: ``linux.check_syscall`` reads when present. Slots from
#: ``experiments/derive_ni_slots.py``, plus 149 (``_sysctl``) from 5.10. Kernels
#: with the 6.9 ``ia32_sys_call()`` switch carry no table, so the row is
#: optional. *native_only* is every slot the ia32 table assigns while
#: ``sys_call_table`` or ``x32_sys_call_table`` leaves it to the shared stub,
#: so neither of those can satisfy this row.
NI_IA32_SYS_CALL_TABLE = NeverAssignedSignature(
    symbol="ia32_sys_call_table",
    generations=(
        PinnedSlots(
            (5, 4),
            slot_set(
                "17,31-32,35,44,53,56,58,98,112-113,127,130,137,166-167,169,188-189,"
                "222-223,251,273,285,387-392,415",
            ),
        ),
        PinnedSlots((5, 10), slot_set("149")),
    ),
    stub_return=-38,
    native_only=tuple(
        sorted(
            slot_set(
                "13,15-16,19-20,45-47,54-55,59,101,128-129,131,134,156,174,177-178,180-185,"
                "205-206,209,211,214-215,236,244,246-247,274,278-279,295-297,299,307,310-311,"
                "322,327-328,335-386,393-414,416-423",
            )
        )
    ),
    optional=True,
    word_bytes=8,
)

#: x86_64 ``x32_sys_call_table`` (``CONFIG_X86_X32_ABI``). It shares the native
#: numbering and stub, and additionally pins the slots whose 64-bit handler x32
#: moved to 512+ (13, 15, 16, 19, 20, 59, 101, ...), which every native table
#: assigns, so the native table cannot match it. Pinned only below 436 and never
#: at 335 (reassigned in 6.11). *max_slots* is 548 (x32-only calls fill the
#: frozen range 512-547), so an adjacent ``sys_call_table`` is not read with it.
NI_X32_SYS_CALL_TABLE = NeverAssignedSignature(
    symbol="x32_sys_call_table",
    generations=(
        PinnedSlots(
            (5, 4),
            slot_set(
                "13,15-16,19-20,45-47,54-55,59,101,127-129,131,134,156,174,177-178,"
                "180-185,205-206,209,211,214-215,222,236,244,246-247,273-274,278-279,"
                "295-297,299,307,310-311,322,327-328,336-423",
            ),
        ),
    ),
    stub_return=-38,
    native_only=tuple(
        sorted(
            slot_set(
                "17,31-32,35,44,53,56,58,98,112-113,130,137,166-167,169,188-189,223,251,285",
            )
        )
    ),
    optional=True,
    max_slots=548,
    word_bytes=8,
)

#: The name-free rows, competing exactly as `ARRAY_SIGNATURES` rows do: every
#: row is scored and the group must agree on one base, so the wrong ABI's row
#: starves on evidence. aarch64 ``compat_sys_call_table`` has no row: nothing
#: reads it, and its short stub runs would make the scan sample every word.
NEVER_ASSIGNED_SIGNATURES: tuple[NeverAssignedSignature, ...] = never_assigned_rows(
    NI_SYS_CALL_TABLE_X86_64,
    NI_SYS_CALL_TABLE_AARCH64,
    NI_IA32_SYS_CALL_TABLE,
    NI_X32_SYS_CALL_TABLE,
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
            sig.symbol: FINGERPRINT_NO_WINDOW_WARNING.format(sig.symbol) for sig in signatures
        }

    recovered: dict[str, int] = {}
    refusals: dict[str, str] = {}
    for sig in signatures:
        slots = _resolve_slots(sig, btf_table, symbols, arch, kaslr_shift)
        found, refusal = _match_signature(
            sig,
            slots,
            dump,
            arch,
            window,
            va_to_phys,
        )
        if found is None:
            refusals[sig.symbol] = refusal
        else:
            recovered[sig.symbol] = found
    return recovered, refusals


def recover_array_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    *,
    symbols: Mapping[str, int],
    kaslr_shift: int,
    va_to_phys: Callable[[int], int | None],
    signatures: Sequence[ArraySignature] = ARRAY_SIGNATURES,
) -> tuple[dict[str, int], dict[str, str]]:
    """Recover each pointer array's base address from the dump's own bytes.

    The counterpart of `recover_table_symbols`, needing no BTF: an ABI index
    times the pointer size is the offset. *symbols* are de-shifted link-frame
    addresses and the returned addresses are runtime VAs.

    Returns the recovered addresses and, keyed by the same symbol names, the
    reason each absent one was refused. A symbol never appears in both.
    """
    names = tuple(dict.fromkeys(signature.symbol for signature in signatures))
    window = _search_window(symbols, arch, kaslr_shift, va_to_phys)
    if window is None:
        return {}, {name: FINGERPRINT_NO_WINDOW_WARNING.format(name) for name in names}

    recovered: dict[str, int] = {}
    refusals: dict[str, str] = {}
    for name in names:
        rows = tuple(sig for sig in signatures if sig.symbol == name)
        found, refusal = _match_array_group(
            name,
            rows,
            dump,
            arch,
            symbols,
            kaslr_shift,
            window,
            va_to_phys,
        )
        if found is None:
            refusals[name] = refusal
        else:
            recovered[name] = found
    return recovered, refusals


def _match_array_group(
    name: str,
    rows: tuple[ArraySignature, ...],
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
    window: _Window,
    va_to_phys: Callable[[int], int | None],
) -> tuple[int | None, str]:
    """Return the array's runtime VA, or None and the reason it was refused.

    Every row that resolves is searched and the group must agree on a single
    base. On a pre-4.17 kernel the bare ``sys_*`` names resolve both ABI rows;
    the wrong layout finds ``read`` at an index holding something else and
    contributes no candidate.
    """
    resolved = tuple((row, _resolve_entries(row, symbols, arch, kaslr_shift)) for row in rows)
    searchable = _searchable_rows(resolved)
    if not searchable:
        return None, _no_abi_refusal(name, rows, resolved)

    bases, anchor_name = _candidates_across_rows(
        searchable,
        dump,
        arch,
        window,
        va_to_phys,
    )
    if len(bases) > 1:
        bases = _without_sibling_arrays(
            bases,
            tuple(row for row, _ in searchable),
            dump,
            arch,
            symbols,
            kaslr_shift,
            va_to_phys,
        )
    return _array_verdict(name, bases, anchor_name, searchable)


def _searchable_rows(
    resolved: tuple[tuple[ArraySignature, tuple[_Slot, ...]], ...],
) -> tuple[tuple[ArraySignature, tuple[_Slot, ...]], ...]:
    """The resolved rows with enough slots to agree and at least one anchor."""
    return tuple(
        (row, slots)
        for row, slots in resolved
        if len(slots) >= row.min_agreeing and any(slot.is_anchor for slot in slots)
    )


def _no_abi_refusal(
    name: str,
    rows: tuple[ArraySignature, ...],
    resolved: tuple[tuple[ArraySignature, tuple[_Slot, ...]], ...],
) -> str:
    """The refusal for an array none of whose rows is searchable."""
    return FINGERPRINT_NO_ABI_WARNING.format(
        name,
        len(rows),
        max((len(slots) for _, slots in resolved), default=0),
        min((row.min_agreeing for row in rows), default=0),
    )


def _array_verdict(
    name: str,
    bases: set[int],
    anchor_name: str,
    searchable: tuple[tuple[ArraySignature, tuple[_Slot, ...]], ...],
) -> tuple[int | None, str]:
    """Accept the single agreed base, or refuse as ambiguous or unmatched."""
    threshold = min(row.min_agreeing for row, _ in searchable)
    if len(bases) == 1:
        base = next(iter(bases))
        logger.debug(
            "%s fingerprinted at runtime VA %#x via '%s'",
            name,
            base,
            anchor_name,
        )
        return base, ""
    if bases:
        return None, FINGERPRINT_ARRAY_AMBIGUOUS_WARNING.format(
            name,
            len(bases),
            threshold,
            anchor_name,
        )
    return None, FINGERPRINT_ARRAY_NO_MATCH_WARNING.format(
        name,
        max(len(slots) for _, slots in searchable),
        threshold,
    )


def _candidates_across_rows(
    searchable: tuple[tuple[ArraySignature, tuple[_Slot, ...]], ...],
    dump: MemoryDump,
    arch: ArchDefinition,
    window: _Window,
    va_to_phys: Callable[[int], int | None],
) -> tuple[set[int], str]:
    """Return every base any row accepted, and the anchor that first found one.

    A set, because two rows accepting the same base is agreement, not
    ambiguity.
    """
    bases: set[int] = set()
    anchor_name = ""
    for row, slots in searchable:
        passing, hit_anchor = _passing_candidates(
            slots,
            row.min_agreeing,
            dump,
            arch,
            window,
            va_to_phys,
        )
        bases.update(passing)
        anchor_name = anchor_name or hit_anchor
    return bases, anchor_name


@dataclass(frozen=True)
class _SiblingTest:
    """A `SiblingDiscriminator` resolved against this dump: offsets and stub VAs."""

    offsets: tuple[int, ...]
    stub_vas: frozenset[int]


def _without_sibling_arrays(
    bases: set[int],
    rows: tuple[ArraySignature, ...],
    dump: MemoryDump,
    arch: ArchDefinition,
    symbols: Mapping[str, int],
    kaslr_shift: int,
    va_to_phys: Callable[[int], int | None],
) -> set[int]:
    """Narrow tied *bases* to the native array, or return them unchanged.

    A tie-break: it answers only when exactly one candidate holds real handlers
    in every native-only slot; otherwise the ambiguity stands for the caller to
    refuse.
    """
    tests = tuple(
        test
        for test in (_resolve_sibling_test(row, symbols, arch, kaslr_shift) for row in rows)
        if test is not None
    )
    if not tests:
        return bases
    native = {
        base
        for base in bases
        if all(_holds_native_handlers(dump, arch, base, t, va_to_phys) for t in tests)
    }
    if len(native) != 1:
        return bases
    logger.debug(
        "%d tied candidates narrowed to %#x by native-only slots",
        len(bases),
        next(iter(native)),
    )
    return native


def _resolve_sibling_test(
    sig: ArraySignature,
    symbols: Mapping[str, int],
    arch: ArchDefinition,
    kaslr_shift: int,
) -> _SiblingTest | None:
    """Resolve *sig*'s discriminator, or None when it has none or no stub resolves."""
    sibling = sig.sibling
    if sibling is None:
        return None
    stub_vas = frozenset(
        arch.reshift_va(symbols[name], kaslr_shift)
        for name in sibling.stub_symbols
        if name in symbols
    )
    if not stub_vas:
        return None
    offsets = tuple(index * arch.pointer_size for index in sibling.indices)
    return _SiblingTest(offsets=offsets, stub_vas=stub_vas)


def _holds_native_handlers(
    dump: MemoryDump,
    arch: ArchDefinition,
    base_va: int,
    test: _SiblingTest,
    va_to_phys: Callable[[int], int | None],
) -> bool:
    """Whether every native-only slot of the array at *base_va* avoids the stub.

    An unreadable slot fails the test: the tie-break acts only on positive
    evidence.
    """
    for offset in test.offsets:
        phys = va_to_phys(base_va + offset)
        word = None if phys is None else _read_word(dump, arch, phys)
        if word is None or word in test.stub_vas:
            return False
    return True


def _resolve_entries(
    sig: ArraySignature,
    symbols: Mapping[str, int],
    arch: ArchDefinition,
    kaslr_shift: int,
) -> tuple[_Slot, ...]:
    """Resolve each entry to an array offset and the address it must hold.

    The offset is index times pointer width. An entry whose handler is not
    exported drops out, letting one row span versions.
    """
    slots = []
    for entry in sig.entries:
        expected = _expected_value(entry.symbols, symbols, arch, kaslr_shift)
        if expected is None:
            continue
        slots.append(
            _Slot(
                member=f"index {entry.index}",
                offset=entry.index * arch.pointer_size,
                expected_va=expected,
                is_anchor=entry.is_anchor,
            )
        )
    return tuple(slots)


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
            sig.symbol,
            len(slots),
            len(sig.members),
            sig.min_agreeing,
            sig.struct_type,
        )

    passing, anchor_name = _passing_candidates(
        slots,
        sig.min_agreeing,
        dump,
        arch,
        window,
        va_to_phys,
    )
    return _signature_verdict(sig, slots, passing, anchor_name)


def _signature_verdict(
    sig: TableSignature,
    slots: tuple[_Slot, ...],
    passing: Sequence[int],
    anchor_name: str,
) -> tuple[int | None, str]:
    """Accept the single passing candidate, or refuse as ambiguous or unmatched."""
    if len(passing) == 1:
        logger.debug(
            "%s fingerprinted at runtime VA %#x via '%s'",
            sig.symbol,
            passing[0],
            anchor_name,
        )
        return passing[0], ""
    if passing:
        return None, FINGERPRINT_AMBIGUOUS_WARNING.format(
            sig.symbol,
            len(passing),
            sig.min_agreeing,
            anchor_name,
        )
    return None, FINGERPRINT_NO_MATCH_WARNING.format(
        sig.symbol,
        len(slots),
        sig.min_agreeing,
    )


def _passing_candidates(
    slots: tuple[_Slot, ...],
    min_agreeing: int,
    dump: MemoryDump,
    arch: ArchDefinition,
    window: _Window,
    va_to_phys: Callable[[int], int | None],
) -> tuple[list[int], str]:
    """Return the bases the first productive anchor accepted, and its name.

    Anchors are alternative ways to locate one table, so a later anchor can
    only re-find what an earlier one accepted.
    """
    for anchor in (slot for slot in slots if slot.is_anchor):
        hits = _anchor_hits(dump, arch, window, anchor)
        passing = [
            base
            for base in hits
            if _count_agreeing(dump, arch, slots, base, va_to_phys) >= min_agreeing
        ]
        if passing:
            return passing, anchor.member
    return [], ""


def _resolve_slots(
    sig: TableSignature,
    btf_table: BTFTypeTable,
    symbols: Mapping[str, int],
    arch: ArchDefinition,
    kaslr_shift: int,
) -> tuple[_Slot, ...]:
    """Resolve each member to a BTF offset and the runtime address it must hold.

    A member survives only when both halves are known; otherwise it leaves the
    signature rather than adding a slot nothing can match.
    """
    slots: list[_Slot] = []
    for member in sig.members:
        offset = btf_member_offset(btf_table, sig.struct_type, member.member)
        expected = _expected_value(member.symbols, symbols, arch, kaslr_shift)
        if offset is None or expected is None:
            continue
        slots.append(
            _Slot(
                member=member.member,
                offset=offset,
                expected_va=expected,
                is_anchor=member.is_anchor,
            )
        )
    return tuple(slots)


def _expected_value(
    names: tuple[str, ...],
    symbols: Mapping[str, int],
    arch: ArchDefinition,
    kaslr_shift: int,
) -> int | None:
    """Return what a slot naming *names* must contain at runtime, or None.

    Zero is a value (an :data:`EXPECT_NULL` member); None means no name in the
    preference list is exported, and the slot is skipped.
    """
    if not names:
        return 0
    link_va = next((symbols[n] for n in names if n in symbols), None)
    return None if link_va is None else arch.reshift_va(link_va, kaslr_shift)


def _search_window(
    symbols: Mapping[str, int],
    arch: ArchDefinition,
    kaslr_shift: int,
    va_to_phys: Callable[[int], int | None],
) -> _Window | None:
    """Build the ``[_etext, _etext + span)`` window, or None if it is not sound.

    Requiring the physical distance between both translated ends to equal the
    virtual one licenses `_Window.va_of`: the region is one contiguous image.
    The span stops at ``_end`` when that is known (`_image_data_span`).
    """
    etext = symbols.get("_etext")
    if etext is None:
        return None
    va_start = arch.reshift_va(etext, kaslr_shift)
    span = _image_data_span(symbols, etext)
    phys_start = va_to_phys(va_start)
    phys_last = va_to_phys(va_start + span - 1)
    if phys_start is None or phys_last is None:
        return None
    if phys_last - phys_start != span - 1:
        return None
    return _Window(va_start=va_start, phys_start=phys_start, span=span)


def _image_data_span(symbols: Mapping[str, int], etext: int) -> int:
    """`TABLE_SEARCH_SPAN`, cut at ``_end`` when that symbol is known.

    Every target is static image data, so nothing past ``_end`` can be one, and
    what lies there (module pages, ftrace records) can be a decoy or, unmapped,
    fail the window's linearity check.
    """
    end = symbols.get("_end")
    if end is None or end <= etext:
        return TABLE_SEARCH_SPAN
    return min(TABLE_SEARCH_SPAN, end - etext)


def search_window_bounds(
    symbols: Mapping[str, int],
    arch: ArchDefinition,
    kaslr_shift: int,
    va_to_phys: Callable[[int], int | None],
) -> tuple[int, int] | None:
    """The ``[_etext, _etext + span)`` runtime-VA window, end exclusive, or None.

    The public face of `_search_window`, for other recoveries that scan the
    same post-text data (``sysctl_table_root``, the mount hash variables).
    """
    window = _search_window(symbols, arch, kaslr_shift, va_to_phys)
    return None if window is None else (window.va_start, window.va_start + window.span)


def _anchor_hits(
    dump: MemoryDump,
    arch: ArchDefinition,
    window: _Window,
    anchor: _Slot,
) -> list[int]:
    """Return candidate table base VAs by finding *anchor*'s address verbatim.

    Searching for one packed pointer, rather than scoring every aligned slot in
    Python, keeps the search fast.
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

    An unreadable slot counts as disagreement. Words are read raw, not through
    a pointer validator, because zero is an expected value here.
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
        return int(
            _struct.unpack(
                arch.pointer_format,
                dump.read(phys, arch.pointer_size),
            )[0]
        )
    except Exception:
        return None
