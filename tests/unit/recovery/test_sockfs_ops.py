"""Tests for the name-free sockfs recovery of ``socket_file_ops`` and its dentry ops.

The BTF fixture lays out just the members the walk reads, at small offsets;
memory is `FakeReads` by runtime VA. The world: a ``super_blocks`` ring of a
decoy superblock (tmpfs magic, its own ``s_d_op``) and the sockfs one; three
tasks on the ``tasks`` ring, two of them sharing a ``files_struct``; and in
the descriptor tables socket files (inode on sockfs, socket linking back), one
regular file, and the same socket file installed twice.
"""

from __future__ import annotations

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.sockfs_ops import (
    MIN_SOCKET_FILES,
    SOCKET_FILE_OPS,
    SOCKET_FILE_OPS_SHAPE_WARNING,
    SOCKET_FILE_OPS_SPLIT_WARNING,
    SOCKET_FILE_OPS_TOO_FEW_WARNING,
    SOCKFS_DENTRY_OPERATIONS,
    SOCKFS_DENTRY_OPS_SHAPE_WARNING,
    SOCKFS_MAGIC,
    SOCKFS_OPS_NO_ANCHOR_WARNING,
    SOCKFS_OPS_NO_BTF_WARNING,
    SOCKFS_OPS_NO_SOCKFS_WARNING,
    SOCKFS_OPS_RING_WARNING,
    recover_sockfs_ops,
)
from tests.unit.recovery.synthetic_swept import FakeReads

_IMAGE = range(0xFFFF_FFFF_8100_0000, 0xFFFF_FFFF_8400_0000)
_TEXT = range(0xFFFF_FFFF_8100_0000, 0xFFFF_FFFF_8200_0000)
_FUNC = 0xFFFF_FFFF_8110_0000

_SUPER_BLOCKS = 0xFFFF_FFFF_8300_0000
_INIT_TASK = 0xFFFF_FFFF_8340_0000
_SOCKET_FILE_OPS = 0xFFFF_FFFF_8232_16A0
_SOCKFS_DOPS = 0xFFFF_FFFF_8232_13C0
_DECOY_DOPS = 0xFFFF_FFFF_8232_2000
_HEAP = 0xFFFF_8880_0100_0000
_TMPFS_MAGIC = 0x0102_1994

#: Member offsets implied by `_btf_table`.
_S_LIST, _S_MAGIC, _S_D_OP = 0, 16, 24
_TASKS, _FILES = 16, 32
_FDT = 8
_MAX_FDS, _FD = 0, 8
_F_INODE, _F_OP, _PRIVATE_DATA = 0, 8, 16
_I_SB = 8
_SOCKET_FILE = 8
_POLL, _RELEASE = 0, 8
_D_DNAME = 24

_STRUCTS: dict[str, tuple[tuple[str, int], ...]] = {
    "list_head": (("next", 0), ("prev", 8)),
    "super_block": (("s_list", _S_LIST), ("s_magic", _S_MAGIC), ("s_d_op", _S_D_OP)),
    "task_struct": (("tasks", _TASKS), ("files", _FILES)),
    "files_struct": (("fdt", _FDT),),
    "fdtable": (("max_fds", _MAX_FDS), ("fd", _FD)),
    "file": (("f_inode", _F_INODE), ("f_op", _F_OP), ("private_data", _PRIVATE_DATA)),
    "inode": (("i_sb", _I_SB),),
    "socket": (("file", _SOCKET_FILE),),
    "file_operations": (("poll", _POLL), ("release", _RELEASE)),
    "dentry_operations": (("d_dname", _D_DNAME),),
}


def _btf_table(*, omit: str | None = None) -> BTFTypeTable:
    """Every struct the walk reads, each member a ``void *``; *omit* drops one struct."""
    types = [
        BTFType(id=0, kind=BTFKind.VOID, name="", size=0),
        BTFType(id=1, kind=BTFKind.PTR, name="", type_id=0),
    ]
    for name, members in _STRUCTS.items():
        if name == omit:
            continue
        types.append(BTFType(
            id=len(types), kind=BTFKind.STRUCT, name=name, size=0x100,
            members=[BTFMember(name=m, type_id=1, bit_offset=off * 8) for m, off in members],
        ))
    return BTFTypeTable(types)


class _World:
    """Builds the synthetic kernel state into one `FakeReads`."""

    def __init__(self) -> None:
        self.memory = FakeReads()
        self._next_heap = _HEAP
        self.sockfs = self._alloc()
        self.decoy_sb = self._alloc()

    def _alloc(self) -> int:
        va = self._next_heap
        self._next_heap += 0x1000
        return va

    def ring(self, nodes: list[int]) -> None:
        """Link *nodes* (list_head VAs) into one closed doubly-linked ring."""
        for i, node in enumerate(nodes):
            self.memory.put(node, nodes[(i + 1) % len(nodes)])
            self.memory.put(node + 8, nodes[i - 1])

    def super_blocks(self, *magics: tuple[int, int]) -> None:
        """The ring from `_SUPER_BLOCKS` over ``(sb, magic)``; each sb's d_op is set."""
        self.ring([_SUPER_BLOCKS] + [sb + _S_LIST for sb, _ in magics])
        for sb, magic in magics:
            self.memory.put(sb + _S_MAGIC, magic)
        self.memory.put(self.sockfs + _S_D_OP, _SOCKFS_DOPS)
        self.memory.put(self.decoy_sb + _S_D_OP, _DECOY_DOPS)
        self.memory.put(_SOCKFS_DOPS + _D_DNAME, _FUNC)
        self.memory.put(_DECOY_DOPS + _D_DNAME, _FUNC)

    def ops(self, va: int) -> int:
        """A file_operations at *va* with text ``poll`` and ``release``."""
        self.memory.put(va + _POLL, _FUNC)
        self.memory.put(va + _RELEASE, _FUNC)
        return va

    def socket_file(self, f_op: int = _SOCKET_FILE_OPS, *, linked: bool = True) -> int:
        """A file on sockfs whose socket links back to it (unless not *linked*)."""
        file, inode, socket = self._alloc(), self._alloc(), self._alloc()
        self.memory.put(file + _F_INODE, inode)
        self.memory.put(file + _F_OP, f_op)
        self.memory.put(file + _PRIVATE_DATA, socket)
        self.memory.put(inode + _I_SB, self.sockfs)
        self.memory.put(socket + _SOCKET_FILE, file if linked else self._alloc())
        return file

    def regular_file(self) -> int:
        """A file whose inode is on the decoy superblock."""
        file, inode = self._alloc(), self._alloc()
        self.memory.put(file + _F_INODE, inode)
        self.memory.put(file + _F_OP, 0xFFFF_FFFF_8240_0000)
        self.memory.put(inode + _I_SB, self.decoy_sb)
        return file

    def files_struct(self, *files: int) -> int:
        """A files_struct whose fdtable holds *files* then one empty slot."""
        files_struct, fdt, fd = self._alloc(), self._alloc(), self._alloc()
        self.memory.put(files_struct + _FDT, fdt)
        self.memory.put(fdt + _MAX_FDS, len(files) + 1, 4)
        self.memory.put(fdt + _FD, fd)
        self.memory.put_words(fd, *files, 0)
        return files_struct

    def tasks(self, *files_structs: int) -> list[int]:
        """init_task plus one task per entry, on one ring, each with its files_struct."""
        tasks = [_INIT_TASK] + [self._alloc() for _ in files_structs[1:]]
        self.ring([task + _TASKS for task in tasks])
        for task, files_struct in zip(tasks, files_structs, strict=True):
            self.memory.put(task + _FILES, files_struct)
        return tasks


def _standard(world: _World, *extra_files: int) -> _World:
    """Sockfs plus a decoy, and four socket files over three tasks."""
    world.super_blocks((world.decoy_sb, _TMPFS_MAGIC), (world.sockfs, SOCKFS_MAGIC))
    world.ops(_SOCKET_FILE_OPS)
    shared_socket = world.socket_file()
    shared = world.files_struct(shared_socket, world.regular_file(), *extra_files)
    world.tasks(
        world.files_struct(),
        shared,
        shared,
        world.files_struct(world.socket_file(), shared_socket, world.socket_file()),
    )
    return world


def _recover(
    world: _World, btf: BTFTypeTable | None = None, head: int | None = _SUPER_BLOCKS,
) -> tuple[dict[str, int], dict[str, str]]:
    return recover_sockfs_ops(
        btf_table=btf or _btf_table(), reads=world.memory, super_blocks_head=head,
        init_task_va=_INIT_TASK, in_image=lambda va: va in _IMAGE,
        is_text=lambda va: va in _TEXT,
    )


def test_unique_answer_publishes_both() -> None:
    found, refusals = _recover(_standard(_World()))
    assert found == {
        SOCKET_FILE_OPS: _SOCKET_FILE_OPS, SOCKFS_DENTRY_OPERATIONS: _SOCKFS_DOPS,
    }
    assert refusals == {}


def test_two_different_f_ops_refuse_socket_file_ops_only() -> None:
    world = _World()
    other = world.ops(0xFFFF_FFFF_8232_1800)
    found, refusals = _recover(_standard(world, world.socket_file(other)))
    assert found == {SOCKFS_DENTRY_OPERATIONS: _SOCKFS_DOPS}
    assert refusals[SOCKET_FILE_OPS].startswith(
        SOCKET_FILE_OPS_SPLIT_WARNING.split("{}")[0])
    assert "2 different f_op values" in refusals[SOCKET_FILE_OPS]


def test_no_sockfs_superblock_refuses_both() -> None:
    world = _World()
    world.super_blocks((world.decoy_sb, _TMPFS_MAGIC), (world.sockfs, _TMPFS_MAGIC))
    found, refusals = _recover(world)
    assert found == {}
    assert refusals == {
        name: SOCKFS_OPS_NO_SOCKFS_WARNING.format(name, 0)
        for name in (SOCKET_FILE_OPS, SOCKFS_DENTRY_OPERATIONS)
    }


def test_two_sockfs_superblocks_refuse_both() -> None:
    world = _World()
    world.super_blocks((world.decoy_sb, SOCKFS_MAGIC), (world.sockfs, SOCKFS_MAGIC))
    _, refusals = _recover(world)
    assert refusals[SOCKFS_DENTRY_OPERATIONS] == SOCKFS_OPS_NO_SOCKFS_WARNING.format(
        SOCKFS_DENTRY_OPERATIONS, 2)


def test_wrong_magic_superblock_is_ignored() -> None:
    """The decoy's own s_d_op (also shaped right) is never the answer."""
    found, _ = _recover(_standard(_World()))
    assert found[SOCKFS_DENTRY_OPERATIONS] != _DECOY_DOPS


def test_magic_is_compared_as_a_whole_word() -> None:
    world = _World()
    world.super_blocks((world.decoy_sb, _TMPFS_MAGIC), (world.sockfs, SOCKFS_MAGIC | 1 << 32))
    _, refusals = _recover(world)
    assert refusals[SOCKET_FILE_OPS] == SOCKFS_OPS_NO_SOCKFS_WARNING.format(SOCKET_FILE_OPS, 0)


def test_unlinked_socket_and_regular_files_do_not_vote() -> None:
    """A sockfs file whose socket names another file, with a foreign f_op, is skipped."""
    world = _World()
    stranger = world.socket_file(world.ops(0xFFFF_FFFF_8232_1800), linked=False)
    found, _ = _recover(_standard(world, stranger))
    assert found[SOCKET_FILE_OPS] == _SOCKET_FILE_OPS


def test_too_few_socket_files_refuse() -> None:
    world = _World()
    world.super_blocks((world.decoy_sb, _TMPFS_MAGIC), (world.sockfs, SOCKFS_MAGIC))
    world.ops(_SOCKET_FILE_OPS)
    world.tasks(world.files_struct(world.socket_file(), world.regular_file()))
    found, refusals = _recover(world)
    assert refusals[SOCKET_FILE_OPS] == SOCKET_FILE_OPS_TOO_FEW_WARNING.format(
        1, MIN_SOCKET_FILES)
    assert found == {SOCKFS_DENTRY_OPERATIONS: _SOCKFS_DOPS}


def test_duplicate_descriptors_count_once() -> None:
    """One socket file installed in two tables, plus one more: exactly two votes."""
    world = _World()
    world.super_blocks((world.decoy_sb, _TMPFS_MAGIC), (world.sockfs, SOCKFS_MAGIC))
    world.ops(_SOCKET_FILE_OPS)
    twice = world.socket_file()
    world.tasks(world.files_struct(twice), world.files_struct(twice))
    _, refusals = _recover(world)
    assert refusals[SOCKET_FILE_OPS] == SOCKET_FILE_OPS_TOO_FEW_WARNING.format(
        1, MIN_SOCKET_FILES)


def test_heap_resident_f_op_refuses() -> None:
    world = _World()
    heap_ops = world.ops(_HEAP + 0x80_0000)
    world.super_blocks((world.decoy_sb, _TMPFS_MAGIC), (world.sockfs, SOCKFS_MAGIC))
    world.tasks(world.files_struct(world.socket_file(heap_ops), world.socket_file(heap_ops)))
    _, refusals = _recover(world)
    assert refusals[SOCKET_FILE_OPS] == SOCKET_FILE_OPS_SHAPE_WARNING.format(heap_ops, 2)


def test_f_op_without_text_release_refuses() -> None:
    world = _standard(_World())
    world.memory.put(_SOCKET_FILE_OPS + _RELEASE, 0)
    _, refusals = _recover(world)
    assert refusals[SOCKET_FILE_OPS] == SOCKET_FILE_OPS_SHAPE_WARNING.format(
        _SOCKET_FILE_OPS, 3)


def test_dentry_ops_without_text_d_dname_refuses() -> None:
    world = _standard(_World())
    world.memory.put(_SOCKFS_DOPS + _D_DNAME, 0)
    found, refusals = _recover(world)
    assert refusals == {
        SOCKFS_DENTRY_OPERATIONS: SOCKFS_DENTRY_OPS_SHAPE_WARNING.format(_SOCKFS_DOPS)}
    assert SOCKET_FILE_OPS in found


def test_smeared_task_ring_keeps_the_prefix() -> None:
    """A back-link mismatch stops the task walk; the tasks before it still vote.

    The task past the smear holds a foreign f_op that would split the vote,
    so a walk that went on past the mismatch would refuse.
    """
    world = _World()
    world.super_blocks((world.decoy_sb, _TMPFS_MAGIC), (world.sockfs, SOCKFS_MAGIC))
    world.ops(_SOCKET_FILE_OPS)
    foreign = world.socket_file(world.ops(0xFFFF_FFFF_8232_1800))
    _, past_smear = world.tasks(
        world.files_struct(world.socket_file(), world.socket_file()),
        world.files_struct(foreign),
    )
    assert _recover(world)[1][SOCKET_FILE_OPS].startswith("'socket_file_ops' was withheld")
    world.memory.put(past_smear + _TASKS + 8, _HEAP + 0x7000_0000)
    found, _ = _recover(world)
    assert found[SOCKET_FILE_OPS] == _SOCKET_FILE_OPS


def test_missing_btf_member_refuses_both() -> None:
    found, refusals = _recover(_standard(_World()), btf=_btf_table(omit="socket"))
    assert found == {}
    assert refusals[SOCKET_FILE_OPS] == SOCKFS_OPS_NO_BTF_WARNING.format(SOCKET_FILE_OPS)


def test_no_super_blocks_head_refuses_both() -> None:
    _, refusals = _recover(_standard(_World()), head=None)
    assert refusals[SOCKFS_DENTRY_OPERATIONS] == SOCKFS_OPS_NO_ANCHOR_WARNING.format(
        SOCKFS_DENTRY_OPERATIONS)


def test_open_super_block_ring_refuses_both() -> None:
    world = _standard(_World())
    world.memory.put(world.sockfs + _S_LIST, 0)
    _, refusals = _recover(world)
    assert refusals[SOCKET_FILE_OPS] == SOCKFS_OPS_RING_WARNING.format(SOCKET_FILE_OPS)
