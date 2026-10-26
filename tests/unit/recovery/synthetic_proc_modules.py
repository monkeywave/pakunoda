"""A synthetic /proc tree, BTF and iterator bodies for the /proc/modules chain.

Shape (6.1 x86_64 offsets where they matter, simplified elsewhere)::

    init_net.proc_net -> "net" pde --.parent--> proc_root (image)
    proc_root.subdir  = rb-tree { "modules", "net" }
    "modules".proc_ops -> modules_proc_ops.proc_open -> OPEN (text)
    OPEN body: first argument = DECOY_OPS (a valid seq_operations, to be
               ignored), second argument = MODULES_OP
    MODULES_OP = { START, STOP, NEXT, SHOW }; START takes &module_mutex and
    &modules, NEXT takes &modules

Bodies are real machine code for the architecture under test, decoded by its
own decoder. Addresses sit in the top 2 GiB so x86 ``mov r64, simm32`` reaches.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.recovery.proc_modules import ProcModulesReads
from tests.unit.arch.test_decode_aarch64 import NOP, RET, add_imm, adrp, bl, words
from tests.unit.arch.test_decode_x86_64 import imm32

if TYPE_CHECKING:
    from pakunoda.arch.base import ArchDefinition

# --- offsets -----------------------------------------------------------------
PROC_NET_OFF = 168
SUBDIR_OFF = 128
SUBDIR_NODE_OFF = 136
NAME_OFF = 160
PARENT_OFF = 88
PDE_OPS_OFF = 48
PROC_OPEN_OFF = 8
FOPS_OPEN_OFF = 112
RB_RIGHT = 8
RB_LEFT = 16
CALLBACK_OFFS = {"start": 0, "stop": 8, "next": 16, "show": 24}

# --- addresses ---------------------------------------------------------------
IMAGE = 0xFFFF_FFFF_8100_0000
TEXT = IMAGE
INIT_NET = IMAGE + 0x0200_0000
PROC_ROOT = IMAGE + 0x0201_0000
MODULES_PROC_OPS = IMAGE + 0x0202_0000
MODULES_OP = IMAGE + 0x0202_1000
DECOY_OPS = IMAGE + 0x0202_2000
MODULES = IMAGE + 0x0203_0000
MODULE_MUTEX = MODULES + 0x20
NAMES = IMAGE + 0x0204_0000
OPEN = TEXT + 0x1000
START = TEXT + 0x2000
NEXT = TEXT + 0x3000
STOP = TEXT + 0x4000
SHOW = TEXT + 0x5000
PROC_NET_PDE = 0xFFFF_8880_1000_0000
MODULES_PDE = 0xFFFF_8880_1000_1000
EXTRA_PDE = 0xFFFF_8880_1000_2000


def in_image(va: int) -> bool:
    return IMAGE <= va < IMAGE + 0x0400_0000


def is_text(va: int) -> bool:
    return TEXT <= va < TEXT + 0x0100_0000


# --- BTF ---------------------------------------------------------------------


def btf(*, proc_ops: bool = True, proc_fops: bool = False, parent: bool = True) -> BTFTypeTable:
    """proc_dir_entry (``proc_ops`` in an anonymous union, or ``proc_fops``), net, ops."""
    pde_members = [
        BTFMember("subdir", 6, SUBDIR_OFF * 8),
        BTFMember("subdir_node", 5, SUBDIR_NODE_OFF * 8),
        BTFMember("name", 3, NAME_OFF * 8),
        BTFMember("data", 9, 80 * 8),
    ]
    if parent:
        pde_members.append(BTFMember("parent", 7, PARENT_OFF * 8))
    if proc_ops:
        pde_members.append(BTFMember("", 10, PDE_OPS_OFF * 8, is_anonymous=True))
    if proc_fops:
        pde_members.append(BTFMember("proc_fops", 9, PDE_OPS_OFF * 8))
    types = [
        BTFType(id=0, kind=BTFKind.VOID, name=""),
        BTFType(id=1, kind=BTFKind.INT, name="char", size=1, bits=8),
        BTFType(id=2, kind=BTFKind.CONST, name="", type_id=1),
        BTFType(id=3, kind=BTFKind.PTR, name="", type_id=2),
        BTFType(
            id=4,
            kind=BTFKind.STRUCT,
            name="net",
            size=4096,
            members=[BTFMember("proc_net", 7, PROC_NET_OFF * 8)],
        ),
        BTFType(
            id=5,
            kind=BTFKind.STRUCT,
            name="rb_node",
            size=24,
            members=[
                BTFMember("__rb_parent_color", 0, 0),
                BTFMember("rb_right", 0, RB_RIGHT * 8),
                BTFMember("rb_left", 0, RB_LEFT * 8),
            ],
        ),
        BTFType(
            id=6, kind=BTFKind.STRUCT, name="rb_root", size=8, members=[BTFMember("rb_node", 0, 0)]
        ),
        BTFType(id=7, kind=BTFKind.PTR, name="", type_id=8),
        BTFType(id=8, kind=BTFKind.STRUCT, name="proc_dir_entry", size=192, members=pde_members),
        BTFType(id=9, kind=BTFKind.PTR, name="", type_id=0),
        BTFType(
            id=10,
            kind=BTFKind.UNION,
            name="",
            size=8,
            members=[BTFMember("proc_ops", 9, 0), BTFMember("proc_dir_ops", 9, 0)],
        ),
        BTFType(
            id=11,
            kind=BTFKind.STRUCT,
            name="proc_ops",
            size=64,
            members=[BTFMember("proc_flags", 0, 0), BTFMember("proc_open", 9, PROC_OPEN_OFF * 8)],
        ),
        BTFType(
            id=12,
            kind=BTFKind.STRUCT,
            name="file_operations",
            size=256,
            members=[BTFMember("owner", 9, 0), BTFMember("open", 9, FOPS_OPEN_OFF * 8)],
        ),
        BTFType(
            id=13,
            kind=BTFKind.STRUCT,
            name="seq_operations",
            size=32,
            members=[BTFMember(m, 9, off * 8) for m, off in CALLBACK_OFFS.items()],
        ),
    ]
    return BTFTypeTable(types)


# --- bodies ------------------------------------------------------------------


def _x86_mov_imm(reg: int, value: int) -> bytes:
    """``mov r64, simm32`` (48 C7 /0), as the 6.1 build emits ``mov $modules_op, %rsi``."""
    return bytes((0x48, 0xC7, 0xC0 | reg)) + imm32(value)


_X86_REG = {"rdi": 7, "rsi": 6, "rdx": 2}


@dataclass(frozen=True)
class BodyKit:
    """Encoders for one architecture: put an address in a register, call, end."""

    arch: ArchDefinition

    def body(self, va: int, loads: list[tuple[str, int]], *, call: bool, end: bool = True) -> bytes:
        if isinstance(self.arch, X86_64Arch):
            return self._x86(loads, call=call, end=end)
        return self._a64(va, loads, call=call, end=end)

    @staticmethod
    def _x86(loads: list[tuple[str, int]], *, call: bool, end: bool) -> bytes:
        code = b"".join(_x86_mov_imm(_X86_REG[reg], value) for reg, value in loads)
        code += b"\xe8\x00\x00\x00\x00" if call else b""
        return code + (b"\xc3" if end else b"\x90")

    @staticmethod
    def _a64(va: int, loads: list[tuple[str, int]], *, call: bool, end: bool) -> bytes:
        ws: list[int] = []
        for reg, value in loads:
            rd = int(reg[1:])
            ws += [adrp(rd, va + 4 * len(ws), value), add_imm(rd, rd, value & 0xFFF)]
        if call:
            ws.append(bl(va + 4 * len(ws), va))
        ws.append(RET if end else NOP)
        return words(*ws)

    def reg(self, index: int) -> str:
        return self.arch.arg_registers[index]


ARCHES: tuple[ArchDefinition, ...] = (X86_64Arch(), AArch64Arch())


# --- memory ------------------------------------------------------------------


@dataclass
class World:
    """Pointers, strings and code of one synthetic kernel."""

    kit: BodyKit
    ptrs: dict[int, int] = field(default_factory=dict)
    blobs: dict[int, bytes] = field(default_factory=dict)
    code: dict[int, bytes] = field(default_factory=dict)

    def raw(self, va: int, size: int) -> bytes | None:
        blob = self.blobs.get(va)
        return None if blob is None else blob.ljust(size, b"\x00")[:size]

    def reads(self) -> ProcModulesReads:
        return ProcModulesReads(
            ptr=self.ptrs.get,
            raw=self.raw,
            in_image=in_image,
            is_kernel_text=is_text,
            code_at=lambda va: (self.code[va], va) if va in self.code else None,
            decode=self.kit.arch.decode_data_references,
        )

    def name(self, pde: int, name: str) -> None:
        at = NAMES + (pde & 0xFFFF)
        self.ptrs[pde + NAME_OFF] = at
        self.blobs[at] = name.encode() + b"\x00"

    def seq_ops(self, va: int, callbacks: tuple[int, int, int, int]) -> None:
        for (_, offset), fn in zip(CALLBACK_OFFS.items(), callbacks, strict=True):
            self.ptrs[va + offset] = fn


def world(arch: ArchDefinition, *, open_offset: int = PROC_OPEN_OFF) -> World:
    """The complete, healthy synthetic kernel for *arch*."""
    w = World(BodyKit(arch))
    w.ptrs[INIT_NET + PROC_NET_OFF] = PROC_NET_PDE
    w.ptrs[PROC_NET_PDE + PARENT_OFF] = PROC_ROOT
    modules_node, net_node = MODULES_PDE + SUBDIR_NODE_OFF, PROC_NET_PDE + SUBDIR_NODE_OFF
    w.ptrs[PROC_ROOT + SUBDIR_OFF] = modules_node
    w.ptrs[modules_node + RB_LEFT], w.ptrs[modules_node + RB_RIGHT] = net_node, 0
    w.ptrs[net_node + RB_LEFT], w.ptrs[net_node + RB_RIGHT] = 0, 0
    w.name(MODULES_PDE, "modules")
    w.name(PROC_NET_PDE, "net")
    w.ptrs[MODULES_PDE + PDE_OPS_OFF] = MODULES_PROC_OPS
    w.ptrs[MODULES_PROC_OPS + open_offset] = OPEN
    w.seq_ops(MODULES_OP, (START, STOP, NEXT, SHOW))
    w.seq_ops(DECOY_OPS, (START, STOP, NEXT, SHOW))
    kit = w.kit
    w.code[OPEN] = kit.body(OPEN, [(kit.reg(0), DECOY_OPS), (kit.reg(1), MODULES_OP)], call=True)
    w.code[START] = kit.body(START, [(kit.reg(0), MODULE_MUTEX), (kit.reg(0), MODULES)], call=False)
    w.code[NEXT] = kit.body(NEXT, [(kit.reg(2), MODULES)], call=False)
    return w
