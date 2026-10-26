"""A synthetic kernel for the static-anchor tests: six statics, three tasks, one kallsyms map.

`build_world` lays ``init_task``, ``init_mm``, ``init_nsproxy``, ``init_cred``,
``init_struct_pid`` and ``init_files`` out in pointer-sized slots (so the same
builder serves 8- and 4-byte pointers), fills them the way the kernel's
initialisers do, and links three off-image tasks -- pid 1, ``kthreadd`` and
a last task -- onto the ``tasks`` and ``children`` rings. The member offsets
it used are returned in `World.expected`, so a test asserts a claim against
the layout it built rather than against a literal.

Knobs: pointer size and byte order, the address frame (x86_64, aarch64,
x86_32), a ``tag`` applied to every stored pointer (PAC/MTE top byte), the
``pids[]`` (pre-4.19) versus ``thread_pid`` variant, and a torn ``tasks``
ring (only ``prev`` links back).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal

from tests.unit.recovery.synthetic_swept import FakeReads

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

#: Slot (in pointer-sized words) of each ``init_task`` member the builder lays out.
TASK_SLOTS = {
    "stack": 1,
    "flags": 2,
    "sched_class": 3,
    "se_group_node": 4,
    "sched_task_group": 6,
    "tasks": 8,
    "mm": 10,
    "active_mm": 11,
    "pid": 12,
    "real_parent": 13,
    "parent": 14,
    "children": 15,
    "sibling": 17,
    "group_leader": 19,
    "ptraced": 20,
    "ptrace_entry": 22,
    "thread_pid": 24,
    "pids": 24,
    "thread_group": 34,
    "real_cred": 36,
    "cred": 37,
    "comm": 38,
}
MM_SLOTS = {
    "pgd": 10,
    "wait_list": 15,
    "mmlist": 19,
    "start_code": 31,
    "end_code": 32,
    "end_data": 34,
    "brk": 35,
    "user_ns": 50,
    "owner": 60,
}
NSPROXY_SLOTS = {
    "uts_ns": 1,
    "ipc_ns": 2,
    "pid_ns_for_children": 4,
    "net_ns": 5,
    "cgroup_ns": 6,
    "time_ns": 7,
    "time_ns_for_children": 8,
}
CRED_SLOTS = {"user": 16, "user_ns": 17, "group_info": 18}
PID_SLOTS = {"numbers": 7}
FILES_SLOTS = {"resize_wait": 1, "fdt": 3, "fdtab": 4, "fd_array": 10}
WINDOW_WORDS = 64


#: The kallsyms spellings of the image start, the page-table root and the
#: ``init_mm.brk`` target on x86: each port's own names beside the generic.
X86_SPELLINGS: dict[str, tuple[str, ...]] = {
    "text": ("_text", "_stext", "startup_64"),
    "pgd": ("swapper_pg_dir", "init_top_pgt"),
    "brk": ("__brk_base", "__bss_stop"),
}
#: arm64 links only the generic labels; ``init_mm.brk`` is ``_end`` there.
ARM64_SPELLINGS: dict[str, tuple[str, ...]] = {
    "text": ("_text", "_stext"),
    "pgd": ("swapper_pg_dir",),
    "brk": ("_end", "__bss_stop"),
}


@dataclass(frozen=True)
class Frame:
    """Where the image and the slab live for one architecture, and how it spells
    the three section symbols the ``init_mm`` rules resolve through the arch."""

    image: int
    slab: int
    percpu: int = 0x4000
    spellings: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType(X86_SPELLINGS)
    )

    @property
    def brk_symbol(self) -> str:
        """The name ``init_mm.brk`` is initialised from on this port."""
        return self.spellings["brk"][0]


X86_64_FRAME = Frame(image=0xFFFF_FFFF_8100_0000, slab=0xFFFF_8880_1000_0000)
AARCH64_FRAME = Frame(
    image=0xFFFF_8000_1000_0000,
    slab=0xFFFF_0000_4000_0000,
    spellings=MappingProxyType(ARM64_SPELLINGS),
)
#: i386 shares x86's ``setup_arch`` but `X86_32Arch` declares no boundary
#: spellings of its own, so the frame carries the generic labels.
X86_32_FRAME = Frame(
    image=0xC100_0000, slab=0xD000_0000, spellings=MappingProxyType(ARM64_SPELLINGS)
)


@dataclass
class World:
    reads: FakeReads
    symbols: dict[str, int]
    expected: dict[str, dict[str, int]] = field(default_factory=dict)
    pointer_size: int = 8

    @property
    def init_task(self) -> int:
        return self.symbols["init_task"]


def _image_symbols(frame: Frame, pointer_size: int) -> dict[str, int]:
    """A kallsyms map with the aliases the rules match against, by address set."""
    base = frame.image
    text = dict.fromkeys(frame.spellings["text"], base)
    sections = {
        "_etext": base + 0xA0_0000,
        "_edata": base + 0x100_0000,
        "init_stack": base + 0x110_0000,
        "init_thread_union": base + 0x110_0000,
        **dict.fromkeys(frame.spellings["pgd"], base + 18874368),
        **dict.fromkeys(frame.spellings["brk"], base + 20971520),
    }
    statics = [
        "init_task",
        "init_mm",
        "init_nsproxy",
        "init_cred",
        "init_struct_pid",
        "init_files",
        "init_fs",
        "init_signals",
        "init_sighand",
        "idle_sched_class",
        "root_task_group",
        "init_css_set",
        "init_uts_ns",
        "init_ipc_ns",
        "init_pid_ns",
        "init_net",
        "init_cgroup_ns",
        "init_time_ns",
        "init_user_ns",
        "root_user",
        "init_groups",
        "kthreadd_task",
    ]
    spacing = WINDOW_WORDS * pointer_size
    placed = {name: base + 0x130_0000 + index * spacing for index, name in enumerate(statics)}
    return {**text, **sections, **placed, "cpu_number": frame.percpu}


def build_world(
    *,
    pointer_size: int = 8,
    byteorder: Literal["little", "big"] = "little",
    frame: Frame = X86_64_FRAME,
    tag: Callable[[int], int] = lambda value: value,
    pids_array: bool = False,
    torn_tasks: bool = False,
    live_mmlist: bool = False,
) -> World:
    symbols = _image_symbols(frame, pointer_size)
    reads = FakeReads(byteorder=byteorder, word_bytes=pointer_size)
    world = World(reads, symbols, pointer_size=pointer_size)
    builder = _Builder(world, tag, frame)
    builder.init_task(pids_array=pids_array, torn_tasks=torn_tasks)
    builder.init_mm(live_mmlist=live_mmlist)
    builder.init_nsproxy()
    builder.init_cred()
    builder.init_struct_pid()
    builder.init_files()
    return world


@dataclass
class _Builder:
    world: World
    tag: Callable[[int], int]
    frame: Frame
    task_slots: dict[str, int] = field(default_factory=lambda: dict(TASK_SLOTS))

    @property
    def size(self) -> int:
        return self.world.pointer_size

    def at(self, instance: str, slot: int) -> int:
        return self.world.symbols[instance] + slot * self.size

    def put(self, va: int, pointer: int) -> None:
        self.world.reads.put(va, self.tag(pointer))

    def self_list(self, instance: str, slot: int) -> None:
        here = self.at(instance, slot)
        self.put(here, here)
        self.put(here + self.size, here)

    def map_instance(self, instance: str, words: int = WINDOW_WORDS) -> None:
        self.world.reads.map(self.world.symbols[instance], words * self.size)

    def record(self, struct: str, slots: dict[str, int]) -> None:
        self.world.expected[struct] = {name: slot * self.size for name, slot in slots.items()}

    # -- init_task and the three tasks on its rings --------------------------------

    def init_task(self, *, pids_array: bool, torn_tasks: bool) -> None:
        self.map_instance("init_task")
        self._task_pointers()
        self._task_lists()
        self._task_pid(pids_array)
        self._tasks_ring(torn_tasks)
        absent = "pids" if not pids_array else "thread_pid"
        self.record("task_struct", {k: v for k, v in self.task_slots.items() if k != absent})

    def _task_pointers(self) -> None:
        s = self.world.symbols
        targets = {
            "stack": s["init_stack"],
            "sched_class": s["idle_sched_class"],
            "sched_task_group": s["root_task_group"],
            "real_parent": s["init_task"],
            "parent": s["init_task"],
            "group_leader": s["init_task"],
            "real_cred": s["init_cred"],
            "cred": s["init_cred"],
        }
        for member, target in targets.items():
            self.put(self.at("init_task", self.task_slots[member]), target)
        self.world.reads.put(self.at("init_task", self.task_slots["flags"]), self.frame.percpu)
        self.world.reads.put_bytes(self.at("init_task", self.task_slots["comm"]), b"swapper/0\x00")
        self._after_comm()

    def _after_comm(self) -> None:
        s = self.world.symbols
        slot = self.task_slots["comm"] + 16 // self.size
        for member in ("fs", "files", "nsproxy", "signal", "sighand"):
            target = {
                "fs": "init_fs",
                "files": "init_files",
                "nsproxy": "init_nsproxy",
                "signal": "init_signals",
                "sighand": "init_sighand",
            }[member]
            self.put(self.at("init_task", slot), s[target])
            self.task_slots[member] = slot
            slot += 1
        self.put(self.at("init_task", slot), s["init_css_set"])
        self.task_slots["cgroups"] = slot
        self.put(self.at("init_task", slot + 1), s["init_signals"] + 2 * self.size)
        self.put(self.at("init_task", slot + 2), s["init_signals"] + 2 * self.size)
        self.put(self.at("init_task", slot + 3), self.frame.slab + 0x7_0000)

    def _task_lists(self) -> None:
        for member in ("se_group_node", "sibling", "ptraced", "ptrace_entry", "thread_group"):
            self.self_list("init_task", self.task_slots[member])

    def _task_pid(self, pids_array: bool) -> None:
        pid = self.world.symbols["init_struct_pid"]
        if not pids_array:
            self.put(self.at("init_task", self.task_slots["thread_pid"]), pid)
            return
        for index in range(3):
            self.put(self.at("init_task", self.task_slots["pids"] + 2 + 3 * index), pid)

    def _tasks_ring(self, torn: bool) -> None:
        """pid 1, kthreadd and a last task, linked through ``tasks``/``children``/``sibling``."""
        size, s = self.size, self.world.symbols
        pid1, kthreadd, last = (self.frame.slab + n * 0x1_0000 for n in (1, 2, 3))
        for task in (pid1, kthreadd, last):
            self.world.reads.map(task, WINDOW_WORDS * size)
        slots = self.task_slots
        tasks, children = (self.at("init_task", slots[m]) for m in ("tasks", "children"))
        tasks_off, sibling_off = slots["tasks"] * size, slots["sibling"] * size
        self.put(tasks, pid1 + tasks_off)
        self.put(tasks + size, last + tasks_off)
        self.put(last + tasks_off, tasks)
        if not torn:
            self.put(pid1 + tasks_off + size, tasks)
            self.put(kthreadd + tasks_off + size, pid1 + tasks_off)
        self.put(children, pid1 + sibling_off)
        self.put(children + size, kthreadd + sibling_off)
        self.put(pid1 + sibling_off + size, children)
        self.put(kthreadd + sibling_off, children)
        self.world.reads.map(s["kthreadd_task"], size)
        self.put(s["kthreadd_task"], kthreadd)
        for child in (pid1, kthreadd):
            for member in ("real_parent", "parent"):
                self.put(child + slots[member] * size, s["init_task"])
            self.put(child + slots["group_leader"] * size, child)

    # -- the other statics ----------------------------------------------------------

    def init_mm(self, *, live_mmlist: bool) -> None:
        self.map_instance("init_mm")
        s = self.world.symbols
        targets = {
            "pgd": s["swapper_pg_dir"],
            "start_code": s["_text"],
            "end_code": s["_etext"],
            "end_data": s["_edata"],
            "brk": s[self.frame.brk_symbol],
            "user_ns": s["init_user_ns"],
            "owner": s["init_task"],
        }
        for member, target in targets.items():
            self.put(self.at("init_mm", MM_SLOTS[member]), target)
        self.self_list("init_mm", MM_SLOTS["wait_list"])
        self._mmlist(live_mmlist)
        self.record("mm_struct", MM_SLOTS)

    def _mmlist(self, live: bool) -> None:
        if not live:
            self.self_list("init_mm", MM_SLOTS["mmlist"])
            return
        here, other = self.at("init_mm", MM_SLOTS["mmlist"]), self.frame.slab + 0x9_0000
        self.world.reads.map(other, 4 * self.size)
        self.put(here, other)
        self.put(here + self.size, other)
        self.put(other, here)
        self.put(other + self.size, here)

    def init_nsproxy(self) -> None:
        self.map_instance("init_nsproxy", 9)
        s = self.world.symbols
        targets = {
            "uts_ns": "init_uts_ns",
            "ipc_ns": "init_ipc_ns",
            "pid_ns_for_children": "init_pid_ns",
            "net_ns": "init_net",
            "cgroup_ns": "init_cgroup_ns",
            "time_ns": "init_time_ns",
            "time_ns_for_children": "init_time_ns",
        }
        for member, target in targets.items():
            self.put(self.at("init_nsproxy", NSPROXY_SLOTS[member]), s[target])
        self.record("nsproxy", NSPROXY_SLOTS)

    def init_cred(self) -> None:
        self.map_instance("init_cred", 21)
        s = self.world.symbols
        for member, target in (
            ("user", "root_user"),
            ("user_ns", "init_user_ns"),
            ("group_info", "init_groups"),
        ):
            self.put(self.at("init_cred", CRED_SLOTS[member]), s[target])
        self.record("cred", CRED_SLOTS)

    def init_struct_pid(self) -> None:
        self.map_instance("init_struct_pid", 10)
        ns_slot = PID_SLOTS["numbers"] + 1
        self.put(self.at("init_struct_pid", ns_slot), self.world.symbols["init_pid_ns"])
        self.record("pid", PID_SLOTS)

    def init_files(self) -> None:
        self.map_instance("init_files", 40)
        base = self.world.symbols["init_files"]
        self.self_list("init_files", FILES_SLOTS["resize_wait"])
        fdtab = FILES_SLOTS["fdtab"]
        self.put(self.at("init_files", FILES_SLOTS["fdt"]), self.at("init_files", fdtab))
        self.put(self.at("init_files", fdtab + 1), self.at("init_files", FILES_SLOTS["fd_array"]))
        self.put(self.at("init_files", fdtab + 2), base + 20 * self.size)
        self.put(self.at("init_files", fdtab + 3), base + 21 * self.size)
        self.record("files_struct", FILES_SLOTS)
