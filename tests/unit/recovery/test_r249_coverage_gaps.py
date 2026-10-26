"""R249 guard branches in three recoveries that no earlier test reached.

1. `sockfs_ops`: a socket file with NULL ``private_data``, the `MAX_FD_SLOTS`
   budget running out, and a descriptor table that cannot be read or is too big.
2. `sched_classes._place_by_chain`: two complete walks that disagree.
3. `list_sentinels._ring_nodes_bridged`: a backward ring that misses a node
   the forward walk reached.

Each reuses the fixtures of the module's own test file.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pakunoda.recovery import sockfs_ops
from pakunoda.recovery.list_sentinels import _ring_nodes_bridged, _walk_links
from pakunoda.recovery.sched_classes import SCHED_CLASSES_LINKED_WARNING
from pakunoda.recovery.sockfs_ops import (
    MAX_FDS_PER_TASK,
    SOCKET_FILE_OPS,
    SOCKFS_MAGIC,
    _SockfsLayout,
)
from tests.unit.recovery import test_sched_classes_r249 as sched_r249
from tests.unit.recovery import test_sockfs_ops as sockfs
from tests.unit.recovery.test_list_sentinels import _PTR
from tests.unit.recovery.test_sched_classes import _CLASS_VA, _all_refused, _population

if TYPE_CHECKING:
    import pytest

    from tests.unit.recovery.synthetic_swept import FakeReads

# --- 1. sockfs_ops ------------------------------------------------------------------------

_LAYOUT = _SockfsLayout(
    s_list=sockfs._S_LIST,
    s_magic=sockfs._S_MAGIC,
    s_d_op=sockfs._S_D_OP,
    tasks=sockfs._TASKS,
    files=sockfs._FILES,
    fdt=sockfs._FDT,
    max_fds=sockfs._MAX_FDS,
    fd=sockfs._FD,
    f_inode=sockfs._F_INODE,
    f_op=sockfs._F_OP,
    private_data=sockfs._PRIVATE_DATA,
    i_sb=sockfs._I_SB,
    socket_file=sockfs._SOCKET_FILE,
    poll=sockfs._POLL,
    release=sockfs._RELEASE,
    d_dname=sockfs._D_DNAME,
    list_prev=8,
)


class TestIsSocketFile:
    def test_a_linked_socket_file_is_one(self) -> None:
        world = sockfs._World()
        file = world.socket_file()
        assert sockfs_ops._is_socket_file(world.memory, file, world.sockfs, _LAYOUT)

    def test_null_private_data_is_not_a_socket_file(self) -> None:
        world = sockfs._World()
        file = world.socket_file()
        world.memory.put(file + sockfs._PRIVATE_DATA, 0)
        assert not sockfs_ops._is_socket_file(world.memory, file, world.sockfs, _LAYOUT)


class TestOpenFilesBudget:
    def _world(self) -> tuple[sockfs._World, list[int]]:
        world = sockfs._World()
        first = [world.socket_file() for _ in range(3)]
        second = [world.socket_file() for _ in range(3)]
        world.tasks(world.files_struct(*first), world.files_struct(*second))
        return world, first + second

    def test_without_a_cap_every_slot_is_read(self) -> None:
        world, files = self._world()
        assert list(sockfs_ops._open_files(world.memory, sockfs._INIT_TASK, _LAYOUT)) == files

    def test_the_walk_stops_once_the_budget_is_spent(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        world, files = self._world()
        monkeypatch.setattr(sockfs_ops, "MAX_FD_SLOTS", 2)
        assert list(sockfs_ops._open_files(world.memory, sockfs._INIT_TASK, _LAYOUT)) == files[:2]

    def test_a_budget_ending_on_a_table_boundary_skips_the_next_task(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        world, files = self._world()
        monkeypatch.setattr(sockfs_ops, "MAX_FD_SLOTS", 4)  # three files + one empty slot
        assert list(sockfs_ops._open_files(world.memory, sockfs._INIT_TASK, _LAYOUT)) == files[:3]


class TestTableSlots:
    def _slots(self, memory: FakeReads, files: int) -> list[int]:
        return list(sockfs_ops._table_slots(memory, files, _LAYOUT, budget=1 << 20))

    def test_a_readable_table_yields_its_slots(self) -> None:
        world = sockfs._World()
        file = world.socket_file()
        assert self._slots(world.memory, world.files_struct(file)) == [file, 0]

    def test_a_null_fdt_yields_nothing(self) -> None:
        world = sockfs._World()
        files_struct = world.files_struct(world.socket_file())
        world.memory.put(files_struct + sockfs._FDT, 0)
        assert self._slots(world.memory, files_struct) == []

    def test_a_null_fd_array_yields_nothing(self) -> None:
        world = sockfs._World()
        files_struct = world.files_struct(world.socket_file())
        fdt = world.memory.ptr(files_struct + sockfs._FDT)
        assert fdt is not None
        world.memory.put(fdt + sockfs._FD, 0)
        assert self._slots(world.memory, files_struct) == []

    def test_zero_max_fds_yields_nothing(self) -> None:
        world = sockfs._World()
        files_struct = world.files_struct(world.socket_file())
        fdt = world.memory.ptr(files_struct + sockfs._FDT)
        assert fdt is not None
        world.memory.put(fdt + sockfs._MAX_FDS, 0, 4)
        assert self._slots(world.memory, files_struct) == []

    def test_an_implausible_max_fds_yields_nothing(self) -> None:
        world = sockfs._World()
        files_struct = world.files_struct(world.socket_file())
        fdt = world.memory.ptr(files_struct + sockfs._FDT)
        assert fdt is not None
        world.memory.put(fdt + sockfs._MAX_FDS, MAX_FDS_PER_TASK + 1, 4)
        assert self._slots(world.memory, files_struct) == []

    def test_a_table_too_big_does_not_derail_recovery(self) -> None:
        world = sockfs._standard(sockfs._World())
        bogus = world.files_struct(*(world.socket_file(0xFFFF_FFFF_8240_0000) for _ in range(4)))
        fdt = world.memory.ptr(bogus + sockfs._FDT)
        assert fdt is not None
        world.memory.put(fdt + sockfs._MAX_FDS, MAX_FDS_PER_TASK + 1, 4)
        assert SOCKFS_MAGIC == sockfs_ops.SOCKFS_MAGIC
        found, refusals = sockfs._recover(world)
        assert refusals == {}
        assert found[SOCKET_FILE_OPS] == sockfs._SOCKET_FILE_OPS


# --- 2. sched_classes._place_by_chain -----------------------------------------------------


def test_a_walk_that_is_not_a_suffix_of_the_longest_refuses() -> None:
    """rt's chain detours through a stranger, so fair's walk is not its tail."""
    memory = sched_r249._chained_memory(_population())
    stranger = _CLASS_VA["idle"] + 0x10_0000
    memory.put(_CLASS_VA["rt"] + sched_r249._NEXT, stranger)
    memory.put(stranger + sched_r249._NEXT, _CLASS_VA["idle"])
    found, refusals = sched_r249._recover_chained(memory)
    assert found == {}
    assert refusals == _all_refused(SCHED_CLASSES_LINKED_WARNING)


# --- 3. list_sentinels._ring_nodes_bridged ------------------------------------------------

_A = 0xFFFF_8880_0100_0000
_B = 0xFFFF_8880_0200_0000
_X = 0xFFFF_8880_0300_0000
_D = 0xFFFF_8880_0400_0000


def _identity(va: int) -> int:
    return va


def _detour_memory() -> dict[int, int]:
    return {
        _A: _X,
        _A + _PTR: _B,
        _X: _D,
        _X + _PTR: _A,
        _D: _D,
        _D + _PTR: _D,
        _B: _D,
        _B + _PTR: _A,
    }


def test_a_detour_off_the_forward_ring_is_not_bridged() -> None:
    """A -> X -> D(detached) forward; A <- B backward, B.next naming D.

    The backward walk closes but meets two strays (D, and X where A.next names
    X instead of B), so the bridge refuses before the subset test. The subset
    test itself (``forward.nodes[:-1] <= backward.nodes``) cannot fail once the
    stray test has passed: closing the backward ring forces ``A.next`` (the
    forward walk's second node) to be its last node, and each earlier one
    follows by the same ``n.next == predecessor`` check, so it is a defensive
    guard rather than a reachable branch.
    """
    memory = _detour_memory()
    backward = _walk_links(_A, _PTR, 0, memory.get, _identity, max_nodes=8)
    assert backward is not None and backward.closed
    assert backward.strays == (_D, _X)
    assert _ring_nodes_bridged(_A, _PTR, memory.get, _identity, max_nodes=8) is None
