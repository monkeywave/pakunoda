"""Recover ``socket_file_ops`` and ``sockfs_dentry_operations`` without names.

Both are ``static const`` objects in ``net/socket.c``. Volatility 3's
``sockstat`` asks of every file whether ``f_op == socket_file_ops`` or
``f_path.dentry->d_op == sockfs_dentry_operations``, so without them it lists
no socket at all. The fingerprint route (`fingerprints.SOCKET_FILE_OPS`,
`fingerprints.SOCKFS_DENTRY_OPERATIONS`) recognises each table by the text
symbols its members hold, and every one of those members -- ``sock_poll``,
``sock_close``, ``sockfs_dname`` -- is file-static. Under
``CONFIG_KALLSYMS=n`` none of them is named, so that route cannot even start.

Both objects are instead *used* by live kernel state, and that use names them:

* ``sockfs_dentry_operations`` is the sockfs superblock's ``s_d_op``:
  ``sockfs_init_fs_context`` hands it to ``init_pseudo``, which stores it
  there. The superblock is identified structurally, as the one on the
  ``super_blocks`` ring whose ``s_magic`` is ``SOCKFS_MAGIC`` -- a stable
  user-visible ABI constant (``statfs`` reports it), not a name.
* ``socket_file_ops`` is the ``f_op`` of every socket file:
  ``sock_alloc_file`` passes it to ``alloc_file_pseudo``. The socket files
  are found through the tasks' descriptor tables, as the files whose
  ``f_inode->i_sb`` is the sockfs superblock and whose ``private_data`` (the
  ``struct socket``) points back at the file through ``socket.file``.

The superblock's own ``s_inodes`` list cannot replace the descriptor walk:
``sock_alloc`` takes its inode from ``new_inode_pseudo``, which never puts it
on ``s_inodes``, so that list is empty on sockfs by construction.

Each answer is published only when it is unique and looks like what it
claims to be. One sockfs superblock, its ``s_d_op`` image-resident with
``d_dname`` in kernel text; and every socket file observed -- at least
`MIN_SOCKET_FILES` of them -- holding one and the same image-resident
``f_op`` whose ``poll`` and ``release`` are in kernel text. A split vote or a
heap-resident value refuses. Every offset comes from BTF; the walk reads only
pointers and pointer-sized words, so the dump's byte order is the reader's
concern, never this module's.
"""

from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.init_task import btf_member_path_offsets
from pakunoda.recovery import fingerprints
from pakunoda.recovery.mount_namespace import MAX_SUPER_BLOCKS, list_members
from pakunoda.recovery.sched_classes import MAX_TASKS as MAX_TASKS

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Iterator

    from pakunoda.parsers.btf.parser import BTFTypeTable
    from pakunoda.recovery.module_symbols import WordReads

logger = logging.getLogger(__name__)

SOCKET_FILE_OPS = fingerprints.SOCKET_FILE_OPS.symbol
SOCKFS_DENTRY_OPERATIONS = fingerprints.SOCKFS_DENTRY_OPERATIONS.symbol
SOCKFS_OPS_SYMBOLS: frozenset[str] = frozenset({SOCKET_FILE_OPS, SOCKFS_DENTRY_OPERATIONS})

#: ``SOCKFS_MAGIC`` from ``include/uapi/linux/magic.h`` ("SOCK"). User-visible
#: ABI: ``statfs`` on a socket descriptor reports it, so it cannot change.
SOCKFS_MAGIC = 0x534F434B

#: Fewest socket files that must agree before their shared ``f_op`` is trusted.
#: One file is an observation, two are a vote; a host with a running daemon
#: has dozens (178 on ``ubuntu-22.04_6.1.128-pakunoda-nokallsyms``).
MIN_SOCKET_FILES = 2

# MAX_TASKS, the most tasks the descriptor walk visits, is imported from
# `sched_classes` (and re-exported) so the two task walks share one bound.

#: Most descriptor slots read from one task's table. ``max_fds`` grows by
#: doubling from 64; a table past this is no descriptor table worth trusting.
MAX_FDS_PER_TASK = 65_536

#: Most descriptor slots read in total, so a corrupt ``max_fds`` cannot turn
#: the walk into a sweep of the dump. The vote is over what was seen.
MAX_FD_SLOTS = 1 << 20

#: Bytes of a descriptor array fetched per bulk read: the smallest page size,
#: so a chunk never straddles two pages of any port. Nothing depends on it
#: matching the real page size -- a short read falls back to per-slot reads.
FD_CHUNK_BYTES = 4096

SOCKFS_OPS_NO_BTF_WARNING = (
    "'{}' was not recovered by the sockfs walk: BTF does not describe every "
    "member it reads (super_block.s_list/s_magic/s_d_op, task_struct.tasks/"
    "files, files_struct.fdt, fdtable.max_fds/fd, file.f_inode/f_op/"
    "private_data, inode.i_sb, socket.file, file_operations.poll/release, "
    "dentry_operations.d_dname, list_head.prev)."
)
SOCKFS_OPS_NO_ANCHOR_WARNING = (
    "'{}' was not recovered by the sockfs walk: 'super_blocks' itself was not "
    "recovered, so there was no superblock ring to find sockfs on."
)
SOCKFS_OPS_RING_WARNING = (
    "'{}' was not recovered by the sockfs walk: the superblock ring from "
    "'super_blocks' did not close as a doubly-linked ring."
)
SOCKFS_OPS_NO_SOCKFS_WARNING = (
    "'{}' was withheld: {} superblocks on the ring carry SOCKFS_MAGIC "
    "(0x534f434b), where the kernel mounts exactly one sockfs."
)
SOCKFS_DENTRY_OPS_SHAPE_WARNING = (
    "'sockfs_dentry_operations' was withheld: the sockfs superblock's s_d_op "
    "{:#x} is not an image-resident dentry_operations whose d_dname is in "
    "kernel text."
)
SOCKET_FILE_OPS_TOO_FEW_WARNING = (
    "'socket_file_ops' was withheld: only {} socket files were found in the "
    "tasks' descriptor tables, fewer than the {} needed to vote."
)
SOCKET_FILE_OPS_SPLIT_WARNING = (
    "'socket_file_ops' was withheld: the {} socket files found hold {} "
    "different f_op values ({}), where every socket file shares one."
)
SOCKET_FILE_OPS_SHAPE_WARNING = (
    "'socket_file_ops' was withheld: the f_op {:#x} shared by {} socket files "
    "is not an image-resident file_operations whose poll and release are in "
    "kernel text."
)


@dataclass(frozen=True)
class _SockfsLayout:
    """Every BTF byte offset the two walks read."""

    s_list: int
    s_magic: int
    s_d_op: int
    tasks: int
    files: int
    fdt: int
    max_fds: int
    fd: int
    f_inode: int
    f_op: int
    private_data: int
    i_sb: int
    socket_file: int
    poll: int
    release: int
    d_dname: int
    list_prev: int


_LAYOUT_MEMBERS: tuple[tuple[str, str], ...] = (
    ("super_block", "s_list"),
    ("super_block", "s_magic"),
    ("super_block", "s_d_op"),
    ("task_struct", "tasks"),
    ("task_struct", "files"),
    ("files_struct", "fdt"),
    ("fdtable", "max_fds"),
    ("fdtable", "fd"),
    ("file", "f_inode"),
    ("file", "f_op"),
    ("file", "private_data"),
    ("inode", "i_sb"),
    ("socket", "file"),
    ("file_operations", "poll"),
    ("file_operations", "release"),
    ("dentry_operations", "d_dname"),
    ("list_head", "prev"),
)


def recover_sockfs_ops(
    *,
    btf_table: BTFTypeTable,
    reads: WordReads,
    super_blocks_head: int | None,
    init_task_va: int,
    in_image: Callable[[int], bool],
    is_text: Callable[[int], bool],
    wanted: Collection[str] | None = None,
) -> tuple[dict[str, int], dict[str, str]]:
    """Return ``(found, refusals)`` for the two sockfs objects, by runtime VA.

    *super_blocks_head* is ``super_blocks``' runtime VA (None when it was not
    recovered); *init_task_va* is init_task's; *reads* reads by runtime VA.
    *in_image* says whether a VA is kernel-image resident, *is_text* whether
    it is kernel text. *wanted* names the objects to decide (None: both);
    each wanted name lands in exactly one of the two dicts, no other does.
    """
    names = SOCKFS_OPS_SYMBOLS if wanted is None else SOCKFS_OPS_SYMBOLS & set(wanted)
    if not names:
        return {}, {}
    offsets = btf_member_path_offsets(btf_table, _LAYOUT_MEMBERS)
    if offsets is None:
        return {}, _refuse_both(_Refusal(SOCKFS_OPS_NO_BTF_WARNING), names)
    layout = _SockfsLayout(*offsets)
    sockfs = _sockfs_super_block(reads, super_blocks_head, layout)
    if isinstance(sockfs, _Refusal):
        return {}, _refuse_both(sockfs, names)
    probe = _Probe(reads, sockfs, init_task_va, layout, in_image, is_text)
    verdicts = {name: verdict(probe) for name, verdict in _VERDICTS.items() if name in names}
    found = {name: va for name, va in verdicts.items() if isinstance(va, int)}
    refusals = {name: why for name, why in verdicts.items() if isinstance(why, str)}
    return found, refusals


@dataclass(frozen=True)
class _Refusal:
    """A refusal shared by both names: its template and the arguments after the name."""

    warning: str
    args: tuple[int, ...] = ()


def _refuse_both(refusal: _Refusal, names: Collection[str]) -> dict[str, str]:
    """*refusal*, formatted with each name first, for each of *names*."""
    return {name: refusal.warning.format(name, *refusal.args) for name in sorted(names)}


@dataclass(frozen=True)
class _Probe:
    """Everything one verdict needs, once the sockfs superblock is known."""

    reads: WordReads
    sockfs: int
    init_task_va: int
    layout: _SockfsLayout
    in_image: Callable[[int], bool]
    is_text: Callable[[int], bool]


def _dentry_ops_verdict(probe: _Probe) -> int | str:
    """`_dentry_ops` over *probe*."""
    return _dentry_ops(probe.reads, probe.sockfs, probe.layout, probe.in_image, probe.is_text)


def _socket_file_ops_verdict(probe: _Probe) -> int | str:
    """`_socket_file_ops` over *probe*."""
    return _socket_file_ops(
        probe.reads, probe.sockfs, probe.init_task_va, probe.layout, probe.in_image, probe.is_text
    )


#: Each object's verdict, by name; computed only for the names asked for.
_VERDICTS: dict[str, Callable[[_Probe], int | str]] = {
    SOCKFS_DENTRY_OPERATIONS: _dentry_ops_verdict,
    SOCKET_FILE_OPS: _socket_file_ops_verdict,
}


def _sockfs_super_block(
    reads: WordReads,
    head: int | None,
    layout: _SockfsLayout,
) -> int | _Refusal:
    """The one superblock on the ring carrying `SOCKFS_MAGIC`, or why there is none.

    Ring members that are not superblocks cannot pass: the ring is closed and
    back-linked (`list_members`), and the magic is compared as a whole word.
    """
    if head is None:
        return _Refusal(SOCKFS_OPS_NO_ANCHOR_WARNING)
    nodes = list_members(head, layout.list_prev, reads.ptr, MAX_SUPER_BLOCKS)
    if nodes is None:
        return _Refusal(SOCKFS_OPS_RING_WARNING)
    sockfs = [
        node - layout.s_list
        for node in nodes
        if reads.word(node - layout.s_list + layout.s_magic) == SOCKFS_MAGIC
    ]
    if len(sockfs) != 1:
        return _Refusal(SOCKFS_OPS_NO_SOCKFS_WARNING, (len(sockfs),))
    return sockfs[0]


def _dentry_ops(
    reads: WordReads,
    sockfs: int,
    layout: _SockfsLayout,
    in_image: Callable[[int], bool],
    is_text: Callable[[int], bool],
) -> int | str:
    """The sockfs superblock's ``s_d_op`` when it is shaped right, else a refusal."""
    d_op = reads.ptr(sockfs + layout.s_d_op) or 0
    d_dname = reads.ptr(d_op + layout.d_dname) if d_op else None
    if not d_op or not in_image(d_op) or not d_dname or not is_text(d_dname):
        return SOCKFS_DENTRY_OPS_SHAPE_WARNING.format(d_op)
    logger.debug("sockfs_dentry_operations=%#x, sockfs sb %#x's s_d_op", d_op, sockfs)
    return d_op


def _socket_file_ops(
    reads: WordReads,
    sockfs: int,
    init_task_va: int,
    layout: _SockfsLayout,
    in_image: Callable[[int], bool],
    is_text: Callable[[int], bool],
) -> int | str:
    """The one ``f_op`` every socket file shares, when shaped right, else a refusal."""
    read_f_ops = (
        reads.ptr(file + layout.f_op) for file in _socket_files(reads, sockfs, init_task_va, layout)
    )
    votes = Counter(f_op for f_op in read_f_ops if f_op is not None)
    total = sum(votes.values())
    if total < MIN_SOCKET_FILES:
        return SOCKET_FILE_OPS_TOO_FEW_WARNING.format(total, MIN_SOCKET_FILES)
    if len(votes) != 1:
        listed = ", ".join(f"{va:#x} x{n}" for va, n in votes.most_common())
        return SOCKET_FILE_OPS_SPLIT_WARNING.format(total, len(votes), listed)
    (f_op,) = votes
    if not _is_file_operations(reads, f_op, layout, in_image, is_text):
        return SOCKET_FILE_OPS_SHAPE_WARNING.format(f_op, total)
    logger.debug("socket_file_ops=%#x, shared by %d socket files", f_op, total)
    return f_op


def _is_file_operations(
    reads: WordReads,
    f_op: int,
    layout: _SockfsLayout,
    in_image: Callable[[int], bool],
    is_text: Callable[[int], bool],
) -> bool:
    """Whether *f_op* is image-resident with ``poll`` and ``release`` in text."""
    if not f_op or not in_image(f_op):
        return False
    slots = (reads.ptr(f_op + layout.poll), reads.ptr(f_op + layout.release))
    return all(slot and is_text(slot) for slot in slots)


def _socket_files(
    reads: WordReads,
    sockfs: int,
    init_task_va: int,
    layout: _SockfsLayout,
) -> Iterator[int]:
    """Each distinct open file whose inode is on *sockfs* and whose socket owns it."""
    seen: set[int] = set()
    for file in _open_files(reads, init_task_va, layout):
        if file in seen:
            continue
        seen.add(file)
        if _is_socket_file(reads, file, sockfs, layout):
            yield file


def _is_socket_file(reads: WordReads, file: int, sockfs: int, layout: _SockfsLayout) -> bool:
    """``file->f_inode->i_sb == sockfs`` and ``file->private_data->file == file``."""
    inode = reads.ptr(file + layout.f_inode)
    if not inode or reads.ptr(inode + layout.i_sb) != sockfs:
        return False
    socket = reads.ptr(file + layout.private_data)
    if not socket:
        return False
    return reads.ptr(socket + layout.socket_file) == file


def _open_files(reads: WordReads, init_task_va: int, layout: _SockfsLayout) -> Iterator[int]:
    """Every non-NULL descriptor slot of every task's table, within `MAX_FD_SLOTS`.

    Tasks sharing one ``files_struct`` (threads, ``CLONE_FILES``) are read once.
    """
    budget = MAX_FD_SLOTS
    tables: set[int] = set()
    for task in _tasks(reads, init_task_va, layout):
        files = reads.ptr(task + layout.files)
        if not files or files in tables:
            continue
        tables.add(files)
        for file in _table_slots(reads, files, layout, budget):
            budget -= 1
            if file:
                yield file
        if budget <= 0:
            return


def _table_slots(
    reads: WordReads,
    files: int,
    layout: _SockfsLayout,
    budget: int,
) -> Iterator[int]:
    """The descriptor slots of one ``files_struct`` (0 for an empty or unreadable one)."""
    fdt = reads.ptr(files + layout.fdt)
    max_fds = reads.u32(fdt + layout.max_fds) if fdt else None
    fd = reads.ptr(fdt + layout.fd) if fdt else None
    if not fd or not max_fds or max_fds > MAX_FDS_PER_TASK:
        return
    yield from _slot_values(reads, fd, min(max_fds, budget), _word_size(layout))


def _slot_values(reads: WordReads, fd: int, count: int, word: int) -> Iterator[int]:
    """``reads.ptr(slot) or 0`` for each of *count* slots from *fd*, read in chunks.

    Each `FD_CHUNK_BYTES`-aligned chunk is fetched with one ``raw`` read. A
    slot whose word lies wholly inside what came back and is all zero bytes
    is NULL in any byte order -- ``ptr`` decodes those same bytes to 0 -- so
    it is answered from the chunk; every other slot (a live pointer, or one
    past a hole) is read with ``ptr`` exactly as the per-slot walk did.
    """
    index = 0
    while index < count:
        start = fd + index * word
        span = min(FD_CHUNK_BYTES - start % FD_CHUNK_BYTES, (count - index) * word)
        in_chunk = max(1, span // word)
        chunk = reads.raw(start, in_chunk * word) or b""
        for slot in range(in_chunk):
            yield _slot_value(reads, chunk, slot * word, start, word)
        index += in_chunk


def _slot_value(reads: WordReads, chunk: bytes, offset: int, start: int, word: int) -> int:
    """The slot at *start* + *offset*: 0 when *chunk* shows it zero, else ``ptr``."""
    raw_word = chunk[offset : offset + word]
    if len(raw_word) == word and not any(raw_word):
        return 0
    return reads.ptr(start + offset) or 0


def _word_size(layout: _SockfsLayout) -> int:
    """The pointer size: ``list_head.prev`` sits one pointer after ``next``.

    `WordReads` exposes no pointer size of its own (only ``ptr``/``raw``/
    ``u32``/``word``), so BTF's ``list_head`` layout is the one source here.
    """
    return layout.list_prev


def _tasks(reads: WordReads, init_task_va: int, layout: _SockfsLayout) -> Iterator[int]:
    """init_task, then each task along ``tasks.next`` while the ring links back.

    The walk stops at init_task again, a revisit, an unreadable link, or the
    first ``next(n).prev != n``: a live capture can smear the ring, and a
    smear only costs tasks here. Nothing published depends on the ring being
    complete -- each socket file carries its own two witnesses and the vote
    must be unanimous -- so a closed-ring judge would refuse for no gain.
    """
    head = init_task_va + layout.tasks
    seen = {head}
    node = head
    yield init_task_va
    for _ in range(MAX_TASKS):
        nxt = reads.ptr(node)
        if not nxt or nxt in seen or reads.ptr(nxt + layout.list_prev) != node:
            return
        seen.add(nxt)
        yield nxt - layout.tasks
        node = nxt
