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

Two shapes of table are described here and they differ only in where a slot's
offset comes from.  A `TableSignature` is a struct, so BTF assigns the offsets
and a kernel without BTF cannot be searched.  An `ArraySignature` is a bare
pointer array indexed by a published ABI number -- ``sys_call_table`` is the
one that matters -- so the offset is arithmetic and no BTF is required at all.
Everything downstream of resolving a slot is shared between them, uniqueness
included.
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


#: Recorded when no architecture's entry list applies to this kernel.
#:
#: The array signatures are per-ABI, and which one applies is decided by which
#: entries resolve rather than by asking the architecture: an aarch64 kernel
#: exports no ``__x64_sys_*`` and an x86_64 kernel exports no
#: ``__arm64_sys_*``, so the wrong row starves itself. Nothing resolving means
#: the kernel exports too few syscall handlers by name to fingerprint with --
#: a genuinely stripped symbol table, not a wrong guess about the ABI.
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

#: Recorded when more than one candidate array cleared the threshold.
#:
#: Same rule as the struct tables and for the same reason. Here the second half
#: of the evidence is doing unusually heavy lifting: a syscall handler's address
#: also appears in the ftrace metadata the kernel keeps beside the table, so a
#: single agreeing slot is common and only agreement at the *ABI's* offsets,
#: found exactly once, identifies the array.
FINGERPRINT_ARRAY_AMBIGUOUS_WARNING = (
    "'{}' was withheld, not merely absent: {} distinct candidates in the "
    "window each carried at least {} entries at their ABI indices, anchored "
    "on '{}'. A signature that matches twice has not identified anything."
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
class EntrySignature:
    """One slot of a pointer array, named by its ABI index and its contents.

    *index* is a published system-call number, which is what makes this usable
    where a struct member name would be: the number is frozen by the kernel's
    userspace ABI -- every compiled binary encodes it -- so it is as much a
    stable name for the slot as ``read_iter`` is for a `file_operations` field.

    *symbols* holds the acceptable names in preference order, which absorbs the
    4.17 change that wrapped every handler: the table holds ``__x64_sys_read``
    on kernels that have the wrapper and bare ``sys_read`` on those that do not.
    """

    index: int
    symbols: tuple[str, ...]
    is_anchor: bool = False


@dataclass(frozen=True)
class SiblingDiscriminator:
    """Slots that tell the native array from a sibling ABI's array of its numbering.

    Some kernels carry a second table that shares the native numbering for
    most calls and so matches every entry of the signature: x86_64's
    ``x32_sys_call_table`` holds ``read`` at 0 and ``close`` at 3 exactly as
    ``sys_call_table`` does. What differs is the calls the sibling ABI numbers
    elsewhere -- x32 has its own ``ioctl`` and ``readv`` at 512 and up -- and
    the sibling points the native slots for those at the not-implemented stub.

    *indices* are those native-only slots, and *stub_symbols* the stub's
    spellings across versions. Every spelling that resolves counts as the stub,
    since which alias the table stores is a build detail. The native array is
    the one candidate whose every native-only slot holds something else.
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

    The array's *length* is deliberately not modelled. Volatility derives the
    system-call table's size itself, and ``dwarf2json`` emits the symbol with
    an array type of ``count`` zero, so a length recovered here would be
    ignored downstream and could only ever be wrong. What is recovered is the
    base address, exactly as for a struct table.

    *sibling* is consulted only when more than one candidate clears the
    threshold; see `SiblingDiscriminator`.
    """

    symbol: str
    entries: tuple[EntrySignature, ...]
    min_agreeing: int = 8
    sibling: SiblingDiscriminator | None = None

    def __post_init__(self) -> None:
        """Reject a signature that cannot be searched for or would be trusted wrongly.

        An entry naming nothing is the array's version of anchoring on NULL: an
        unimplemented system call holds ``sys_ni_syscall``, a value some
        hundred slots of the real table share, so a slot with no name attached
        corroborates nothing and must not be spelled at all. A negative index
        would read behind the base and score a table that is not there.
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
#: A target that is an *array* rather than a struct is the one case that got a
#: second shape instead: see `ARRAY_SIGNATURES`.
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

    4.17 renamed every handler from ``sys_read`` to ``__x64_sys_read`` when the
    pt_regs wrappers landed, and aarch64 spells the same wrapper
    ``__arm64_sys_read``. Writing both keeps one row spanning that boundary.
    """
    return EntrySignature(
        index=index,
        symbols=(f"{prefix}{name}", f"sys_{name}"),
        is_anchor=is_anchor,
    )


#: ``sys_call_table`` as x86_64 numbers it, from ``arch/x86/entry/syscalls``.
#:
#: ``linux.check_syscall`` requires this symbol and nothing substitutes for it,
#: and it is absent from every ``CONFIG_KALLSYMS_ALL=n`` kernel while the
#: handlers it points at are all present -- the same asymmetry the struct
#: tables exploit, over an array instead.
#:
#: The numbers are not a heuristic and cannot drift. A system-call number is
#: burned into every binary ever compiled against the ABI, so ``read`` is 0 on
#: x86_64 permanently, in the way ``read_iter`` is permanently the name of a
#: `file_operations` member. Measured on ``linux-6.14.0-37-generic``: 467 of
#: the array's 468 slots hold an exported ``__x64_sys_*`` address, and indices
#: 0 through 3 read ``read``, ``write``, ``open``, ``close``.
#:
#: Twelve entries are declared and eight are required. Not all twelve because
#: the set drifts at the edges -- a kernel built without a syscall does not
#: export its handler -- and eight known addresses landing on eight exact ABI
#: offsets is already far past what an unrelated array reproduces. The four
#: anchors are the lowest-numbered calls, present since Linux had numbers.
#:
#: Mainline 6.9 moved dispatch to ``x64_sys_call``, a switch (1e3ad78334a6,
#: backported to 5.15.154, 6.1.85, 6.6.26 and 6.8.5; still absent at 5.10.240
#: and 5.4.294), and did not retire the array: it is still emitted
#: (``kernel/trace/trace_syscalls.c`` reads it) but no longer used for
#: dispatch. Verified against the 6.14 image above and against 6.8 and 6.11
#: profiles, all of which carry the array.
#:
#: A ``CONFIG_X86_X32`` kernel carries ``x32_sys_call_table`` beside it, which
#: matches all twelve entries. Measured on ``ubuntu-20.04_5.4.0-216-generic``:
#: two 12-of-12 candidates, the x32 table 0x1120 below the native one. The x32
#: table's slots 13, 15, 16, 19 and 20 (``rt_sigaction``, ``rt_sigreturn``,
#: ``ioctl``, ``readv``, ``writev``) and 59 and 101 (``execve``, ``ptrace``)
#: -- calls the ``64`` ABI column of ``syscall_64.tbl`` reserves to native
#: callers -- hold ``__x64_sys_ni_syscall``, while the native table's hold the
#: real handlers. ``ia32_sys_call_table`` cannot tie: its index 0 is
#: ``restart_syscall``, so the ``read`` anchor never lands on it.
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
#: A different row rather than a parameter on the first, because the numbering
#: is the signature: aarch64 took the generic table, where ``read`` is 63 and
#: there is no ``fork`` at all, and no arithmetic maps one layout onto the
#: other. ``clone`` and ``openat`` stand in for the calls the generic ABI
#: dropped.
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
#: Rows sharing a ``symbol`` are competing ABI layouts for one array, not two
#: targets: `recover_array_symbols` searches every row that resolves and
#: requires the whole group to agree on one base, so adding an architecture is
#: adding a row and never a branch.
ARRAY_SIGNATURES: tuple[ArraySignature, ...] = (
    SYS_CALL_TABLE_X86_64,
    SYS_CALL_TABLE_AARCH64,
)

#: The symbol names `recover_array_symbols` can supply, for the caller that
#: unions them into the set of symbols worth reporting as absent.
#:
#: Exported as a set rather than derived at each use site because the rows are
#: many-to-one onto names, and a caller counting rows would over-report.
ARRAY_SIGNATURE_SYMBOLS: frozenset[str] = frozenset(
    signature.symbol for signature in ARRAY_SIGNATURES
)


def slot_set(spec: str) -> frozenset[int]:
    """``"134,177-178"`` as ``{134, 177, 178}``: measured slot lists, written compactly."""
    slots: set[int] = set()
    for part in spec.split(","):
        low, _, high = part.partition("-")
        slots.update(range(int(low), int(high or low) + 1))
    return frozenset(slots)


@dataclass(frozen=True)
class PinnedSlots:
    """System-call slots no kernel at or above *since* assigns, as measured."""

    since: tuple[int, int]
    slots: frozenset[int]


@dataclass(frozen=True)
class NeverAssignedSignature:
    """A system-call array recognised without a single handler name.

    The counterpart of `ArraySignature` for a kernel that exports no
    ``__x64_sys_*`` / ``__arm64_sys_*`` at all (``CONFIG_KALLSYMS=n``): what
    survives is the ABI's *holes*. A number that was never assigned, or was
    retired, holds the not-implemented stub in every kernel of the ABI, so a
    table is identified by one value N standing in all of those slots, N
    returning ``-ENOSYS``, and every other slot holding distinct text.

    *generations* are cumulative: each adds the slots retired by its
    ``since`` release, and the first one's ``since`` is the measured floor --
    below it nothing was measured and the signature abstains. *native_only*
    are slots that must **not** hold N, the x32-twin discriminator of
    `X86_64_NATIVE_ONLY_SLOTS`; empty for an ABI without such a sibling.
    *stub_return* is what N must return: ``-ENOSYS``, which the asm-generic
    and x86 errno tables both number 38. It is row data, not an assumption of
    the validator, so an ABI that numbers ``ENOSYS`` differently says so here.

    *optional* marks a table a kernel may simply not be built with
    (``CONFIG_IA32_EMULATION``, ``CONFIG_X86_X32_ABI``, or the 6.9 switch
    dispatch that replaced both arrays and was backported to the 5.15.y,
    6.1.y, 6.6.y and 6.8.y stable trees).
    Its absence is the normal state of such a kernel, so it says nothing
    about the regime: an optional row neither opens the name-free route --
    only a missing required row does -- nor files a refusal when it finds no
    table. It is searched alongside the required rows and published only on
    a unique match, like any other.

    *max_slots* bounds a table whose size the ABI fixes, so a table the linker
    placed directly before another text-pointer array is not read as one with
    it (its length is otherwise the first slot that is not text); None leaves
    the validator's own bound.

    *word_bytes* is the pointer width of the kernel the table lives in, for a
    table only one width carries (the x86_64 compat twins hold 64-bit
    pointers), so it never competes on an architecture of another width; None
    lets every width score it.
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
        """The lowest release the pinned slots were measured on."""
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


#: x86_64 ``sys_call_table``'s never-assigned slots, measured by
#: ``experiments/derive_ni_slots.py`` on 5.4.0-216, 5.10.0-36, 6.1.128,
#: 6.8.0-52 and 6.11.4: 103 slots on all five, 156 (``_sysctl``) from 5.10 and
#: 212 (``lookup_dcookie``) from 6.8. Slot 335 is deliberately absent: it is
#: the stub up to 6.10 and a real handler on 6.11. The x32 twin on 5.4 holds
#: the stub in all 103 too, which `X86_64_NATIVE_ONLY_SLOTS` rejects;
#: ``ia32_sys_call_table`` matches 7 of them.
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

#: aarch64 ``sys_call_table``'s never-assigned slots, measured on 5.15.0-131,
#: 6.1.0-28, 6.8.5 and 6.8.0-106: 146 slots on all four, 18
#: (``lookup_dcookie``) from 6.8. ``compat_sys_call_table`` holds the same
#: stub but in only 5-6 of them.
NI_SYS_CALL_TABLE_AARCH64 = NeverAssignedSignature(
    symbol="sys_call_table",
    generations=(
        PinnedSlots((5, 15), slot_set("42,244-259,295-423")),
        PinnedSlots((6, 8), slot_set("18")),
    ),
    stub_return=-38,
)

#: x86_64 ``ia32_sys_call_table`` (``CONFIG_IA32_EMULATION``), the one compat
#: table ``linux.check_syscall`` reads (guarded: absent means one table, not
#: an error). Measured by ``experiments/derive_ni_slots.py`` (``compat`` key)
#: on 5.4.0-216 and 5.10.0-36: 31 slots on both, 149 (``_sysctl``) from 5.10;
#: the i386 numbering reassigned none of them. 6.1.128, 6.8.0-52 and 6.11.4
#: carry no table at all (the 6.9 ``ia32_sys_call()`` switch, backported), so
#: the row is optional and must find nothing there. Its longest pinned block
#: is six slots (387-392), so its stub runs are short; *native_only* is every
#: slot the ia32 table assigns on both kernels while ``sys_call_table`` or
#: ``x32_sys_call_table`` always leaves it to the shared stub. Against those
#: two the pinned set scores 7/32 and 10/31 with 97-131 forbidden slots held.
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

#: x86_64 ``x32_sys_call_table`` (``CONFIG_X86_X32_ABI``), measured on the one
#: kernel that has it, 5.4.0-216 (548 entries): 140 slots. It shares the native
#: numbering and stub, so it is the native table's twin from the other side:
#: it holds the stub in all 104 of the native holes plus the 36 slots whose
#: 64-bit handler x32 moved to 512+ (13, 15, 16, 19, 20, 59, 101, ...), which
#: every native table assigns -- native scores 103-104/140 and fails there.
#: Pinned only below 436, the shortest table of the numbering (new common
#: calls land above it), and never at 335 (native reassigned it in 6.11).
#: *native_only* is the ia32 table's always-stub slots that x32 assigns.
#: *max_slots* is 548: the x32-only calls fill 512-547, a range the ABI froze,
#: and on 5.4 the linker puts ``sys_call_table`` directly after it, so without
#: the bound the two read as one 984-slot table whose handlers repeat.
#: No Volatility plugin reads it; it is recovered for the profile's sake.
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
#: starves on evidence rather than being deselected by architecture.
#:
#: aarch64 ``compat_sys_call_table`` has clean measured data (52 slots from
#: 5.15, 249 from 6.8; native scores 5-7/53) but no row: no Volatility
#: checkout reads it, and its longest pinned block is three slots, so the
#: stub-run scan would sample every word of the window for a symbol nothing
#: consumes.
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

    The counterpart of `recover_table_symbols` for arrays, and it takes no BTF:
    an ABI index times the pointer size is the offset, so this runs unchanged
    on a kernel that carries no type information at all. That is the point --
    the kernels missing ``sys_call_table`` from their symbol table are largely
    the same pre-BTF kernels a struct fingerprint cannot help.

    *symbols* are de-shifted link-frame addresses and the returned addresses are
    runtime VAs, matching `recover_table_symbols` exactly so one caller can
    de-shift both results once.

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

    Every row that resolves is searched and the *group* must agree on a single
    base. Applicability is therefore decided by evidence rather than by asking
    the architecture, which matters on a pre-4.17 kernel: there the handlers are
    spelled bare ``sys_read`` and both ABI rows resolve, so a rule that picked
    a row by counting resolved entries would pick by coin toss. The wrong
    layout instead looks for ``read`` at an index holding something else, finds
    nothing, and contributes no candidate.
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

    A set, because two rows accepting the same base is agreement rather than
    ambiguity: the caller counts distinct addresses, so a layout that happens
    to corroborate another cannot inflate the count and force an abstention.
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

    A tie-break, not a second search: it runs only once several candidates
    have each cleared the signature, and it answers only when exactly one of
    them holds real handlers in every native-only slot. Anything else -- no
    row with a discriminator, the stub not exported, two survivors, none --
    leaves the ambiguity standing for the caller to refuse.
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

    An unreadable slot fails the test: it proves nothing about the array, and
    the tie-break may only ever act on positive evidence.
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

    Where `_resolve_slots` asks BTF for the offset, this multiplies: an array's
    element size is the pointer width and its index is the ABI's. An entry
    whose handler this kernel does not export drops out on the same rule that
    drops a struct member, which is what lets one row span the versions that
    added and removed system calls.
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

    Stops at the first anchor that accepts anything rather than merging every
    anchor's verdict. The anchors are alternative ways of locating one table,
    so a later anchor can only re-find what an earlier one already accepted,
    while an anchor that finds nothing is evidence about that anchor's address
    being rarer or commoner than assumed -- not about the table.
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

    A member survives only when both halves are known, so a struct BTF does not
    describe and a function this kernel did not export fail the same way: the
    member leaves the signature instead of poisoning it with a slot nothing can
    match.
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

    Zero is a value here and not an absence, which is why this returns None
    rather than a falsy default: a member declared :data:`EXPECT_NULL` is
    checked, while one whose function this kernel does not export is skipped.

    Takes the names rather than the signature object so that a struct member
    and an array entry resolve through the same rule: both are a preference
    list over spellings, and neither should own a private copy of it.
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

    The linearity check is what licenses `_Window.va_of`: the kernel-image
    mapping is a fixed delta, so translating both ends and requiring the
    physical distance to equal the virtual one proves the region is one
    contiguous image rather than something a page-table walk stitched together.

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
    """`TABLE_SEARCH_SPAN`, cut at ``_end`` when that symbol is known (R249).

    Every object these routes look for is static image data, so nothing past
    ``_end`` can be one -- but whatever is mapped there (module pages on Pixel 7
    Android, ftrace records past ``_end`` on a 5.10 x86_64 kernel) can be a
    decoy, or, unmapped, make the whole window fail its linearity check. Both
    happened. Without ``_end`` the fixed span stands.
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

    The public face of `_search_window` for recoveries outside this module
    that scan the same post-text data (``sysctl_table_root``, the mount hash
    variables). Sharing it keeps one definition of "the data past text" and
    of the linearity check that licenses reading it as one block.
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
        return int(
            _struct.unpack(
                arch.pointer_format,
                dump.read(phys, arch.pointer_size),
            )[0]
        )
    except Exception:
        return None
