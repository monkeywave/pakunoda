"""Task 0.3 spike: read struct field offsets off displacement immediates.

Throwaway MEASUREMENT.  Disassembles a handful of named kernel functions in a
self-built vmlinux (ELF with .BTF + full .symtab), tracks SysV argument
registers linearly, and labels every `disp(%reg)` memory operand with the BTF
member at that displacement in the struct the register points to.

Usage:
    env/bin/python experiments/layout_spikes/accessor_spike.py \
        ~/Downloads/kallsyms_all_n-data/vmlinux [--verbose]

Requires `xcrun llvm-objdump` (Xcode) or `llvm-objdump` on PATH.
"""
from __future__ import annotations

import re
import shutil
import struct
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFParser, BTFType, BTFTypeTable
from pakunoda.init_task import btf_member_path_type, is_anonymous_member

MASK64 = (1 << 64) - 1

FUNCTIONS = [
    "__set_task_comm", "__get_task_comm", "release_task", "__ptrace_unlink",
    "__ptrace_link", "get_task_mm", "exit_mm", "mm_update_next_owner",
    "do_notify_parent", "commit_creds", "override_creds", "exit_files",
    "exit_fs", "task_state_to_char", "tracing_record_taskinfo",
    "trace_event_raw_event_sched_switch", "__mmdrop", "find_module_all",
    "module_flags", "__module_address", "copy_process",
]
INTERIOR_FUNCTIONS = [
    "mm_update_next_owner", "do_task_stat", "show_state_filter", "copy_process",
]
CONTRACT = {
    "task_struct": [
        "comm", "pid", "tgid", "tasks", "real_parent", "parent", "group_leader",
        "mm", "active_mm", "cred", "real_cred", "files", "fs", "ptrace",
        "ptraced", "ptrace_entry", "exit_state", "__state", "flags", "signal",
        "sighand", "thread_pid",
    ],
    "mm_struct": ["pgd", "mm_users", "mm_count", "mmap_lock", "owner"],
    "module": ["name", "state", "list", "taints", "mem", "core_layout"],
}
CONTRACT_STRUCTS = ("task_struct", "mm_struct", "module", "signal_struct")

# ---------------------------------------------------------------- ELF64 reader


@dataclass(frozen=True)
class ElfSymbol:
    name: str
    value: int
    size: int
    stype: int  # STT_*
    shndx: int


@dataclass
class Elf64:
    sections: dict[str, tuple[int, int, int]]  # name -> (sh_addr, sh_offset, sh_size)
    symbols: list[ElfSymbol]
    data: bytes

    def section_bytes(self, name: str) -> bytes:
        addr, off, size = self.sections[name]
        return self.data[off:off + size]

    def section_addr(self, name: str) -> int:
        return self.sections[name][0]


def read_elf64(path: Path) -> Elf64:
    data = path.read_bytes()
    assert data[:4] == b"\x7fELF" and data[4] == 2, "not ELF64"
    (e_shoff,) = struct.unpack_from("<Q", data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    raw = []
    for i in range(e_shnum):
        sh = struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        raw.append(sh)  # name, type, flags, addr, offset, size, link, info, align, entsize
    shstr_off = raw[e_shstrndx][4]

    def cstr(off: int) -> str:
        end = data.index(b"\x00", off)
        return data[off:end].decode("ascii", "replace")

    sections = {cstr(shstr_off + sh[0]): (sh[3], sh[4], sh[5]) for sh in raw}
    symtab = next(sh for sh in raw if sh[1] == 2)  # SHT_SYMTAB
    strtab = raw[symtab[6]]
    symbols = []
    for i in range(symtab[5] // 24):
        st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", data, symtab[4] + i * 24
        )
        symbols.append(ElfSymbol(cstr(strtab[4] + st_name), st_value, st_size, st_info & 0xF, st_shndx))
    return Elf64(sections, symbols, data)


# ---------------------------------------------------------------- BTF helpers


def func_param_structs(table: BTFTypeTable, name: str) -> list[str | None] | None:
    """Parameter struct names of FUNC *name* (PTR -> qualifiers -> STRUCT)."""
    funcs = [t for t in table.get_by_name(name) if t.kind == BTFKind.FUNC]
    if not funcs:
        return None
    proto = table[funcs[0].type_id]
    out: list[str | None] = []
    for _pname, ptype in proto.params:
        out.append(pointee_struct(table, ptype))
    return out


def pointee_struct(table: BTFTypeTable, type_id: int) -> str | None:
    t = table.resolve_type(type_id)
    if t.kind != BTFKind.PTR:
        return None
    pointee = table.resolve_type(t.type_id)
    if pointee.kind in (BTFKind.STRUCT, BTFKind.UNION) and pointee.name:
        return pointee.name
    return None


def struct_by_name(table: BTFTypeTable, name: str) -> BTFType | None:
    cands = [t for t in table.get_by_name(name) if t.kind in (BTFKind.STRUCT, BTFKind.UNION) and t.members]
    return cands[0] if cands else None


def _member_extent(table: BTFTypeTable, m) -> int:
    t = table.resolve_type(m.type_id)
    if t.kind == BTFKind.PTR:
        return 8
    if t.kind == BTFKind.ARRAY:
        et = table.resolve_type(t.elem_type)
        esz = et.size if et.kind != BTFKind.PTR else 8
        return max(esz * t.nelems, 1)
    return max(t.size, 1)


def member_at(table: BTFTypeTable, container: BTFType, off: int, depth: int = 8):
    """(named member path, sub-offset, member type_id) covering byte *off*.

    Anonymous struct/union members are descended; named ones are not, so the
    answer is `tasks` with sub-offset 8 rather than `tasks.next`.
    """
    best = None
    for m in container.members:
        if m.bit_size:
            continue  # bitfield: not byte-addressable
        mo = m.bit_offset // 8
        ext = _member_extent(table, m)
        if not (mo <= off < mo + ext):
            continue
        if is_anonymous_member(m) and depth > 0:
            inner = table.resolve_type(m.type_id)
            if inner.kind in (BTFKind.STRUCT, BTFKind.UNION) and inner.members:
                found = member_at(table, inner, off - mo, depth - 1)
                if found is not None:
                    return found
            continue
        cand = (m.name, off - mo, m.type_id)
        if best is None or cand[1] < best[1]:
            best = cand
    return best


def type_id_at(table: BTFTypeTable, container: BTFType, off: int) -> int | None:
    """type_id of the innermost member starting exactly at byte *off*."""
    found = member_at(table, container, off)
    if found is None:
        return None
    _name, sub, tid = found
    inner = table.resolve_type(tid)
    if inner.kind in (BTFKind.STRUCT, BTFKind.UNION) and inner.members:
        return type_id_at(table, inner, sub)  # e.g. thread_node.next at sub 0
    return tid if sub == 0 else None


def inner_path(table: BTFTypeTable, type_id: int, sub: int) -> str:
    """For a named struct-typed member, the path inside it ('next')."""
    t = table.resolve_type(type_id)
    if t.kind in (BTFKind.STRUCT, BTFKind.UNION) and t.members:
        found = member_at(table, t, sub)
        if found:
            tail = inner_path(table, found[2], found[1])
            return found[0] + (("." + tail) if tail else "")
    return ""


def label_access(table: BTFTypeTable, sname: str | None, off: int) -> str:
    if sname is None:
        return "?"
    st = struct_by_name(table, sname)
    if st is None:
        return f"{sname}??"
    if off < 0 or off >= st.size:
        return f"{sname}+{off:#x}(out of range)"
    found = member_at(table, st, off)
    if found is None:
        return f"{sname}+{off:#x}(gap)"
    name, sub, tid = found
    s = f"{sname}.{name}"
    if sub:
        s += f"+{sub:#x}"
        ip = inner_path(table, tid, sub)
        if ip:
            s += f"({ip})"
    return s


# ---------------------------------------------------------------- disassembly


def objdump_cmd() -> list[str]:
    if shutil.which("xcrun"):
        return ["xcrun", "llvm-objdump"]
    for c in ("llvm-objdump", "objdump"):
        if shutil.which(c):
            return [c]
    raise SystemExit("no objdump available")


INSN_RE = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} ?)+)\s*$")  # objdump: "addr: bytes\tmnem\tops # comment"


@dataclass
class Insn:
    addr: int
    size: int
    mnem: str
    ops: list[str]
    comment: str


def disassemble(path: Path, start: int, stop: int) -> list[Insn]:
    out = subprocess.run(
        objdump_cmd() + ["-d", "--x86-asm-syntax=att", f"--start-address={start:#x}",
                         f"--stop-address={stop:#x}", str(path)],
        capture_output=True, text=True, check=True,
    ).stdout
    insns: list[Insn] = []
    for line in out.splitlines():
        fields = line.split("\t")
        m = INSN_RE.match(fields[0]) if len(fields) >= 2 else None
        if not m:
            continue
        addr = int(m.group(1), 16)
        nbytes = len(m.group(2).split())
        mnem = fields[1].strip()
        rest = fields[2] if len(fields) > 2 else ""
        ops_s, _, comment = rest.partition("#")
        insns.append(Insn(addr, nbytes, mnem, split_operands(ops_s.strip()), comment.strip()))
    return insns


def split_operands(s: str) -> list[str]:
    ops, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            ops.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        ops.append(cur.strip())
    return ops


# ---------------------------------------------------------------- registers

REG_CANON: dict[str, str] = {}
for _r in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
    full = "r" + _r
    for alias in (full, "e" + _r, _r, _r[0] + "l" if _r in ("ax", "bx", "cx", "dx") else _r + "l", _r[0] + "h"):
        REG_CANON[alias] = full
for _n in range(8, 16):
    for suf in ("", "d", "w", "b"):
        REG_CANON[f"r{_n}{suf}"] = f"r{_n}"
REG_CANON["rip"] = "rip"

ARG_REGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
CALLER_SAVED = {"rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"}
NON_WRITING = {"cmp", "test", "bt", "push", "call", "ret", "nop", "j", "ud2", "int3", "lock", "prefetch", "endbr64", "hlt", "pause", "sfence", "lfence", "mfence", "bts", "btr", "btc", "xchg"}
MEM_RE = re.compile(r"^(?:%(\w+):)?(-?0x[0-9a-f]+|-?\d+)?(\((%\w+)?(?:,(%\w+)(?:,(\d))?)?\))?$")


def canon(reg: str) -> str:
    return REG_CANON.get(reg.lstrip("%"), reg.lstrip("%"))


@dataclass(frozen=True)
class Val:
    kind: str          # ARG / CUR / DEREF
    arg: int = -1
    deref_disp: int = 0
    delta: int = 0

    def shifted(self, d: int) -> "Val":
        return Val(self.kind, self.arg, self.deref_disp, self.delta + d)

    def base_str(self) -> str:
        if self.kind == "ARG":
            s = f"ARG{self.arg}"
        elif self.kind == "CUR":
            s = "CURRENT"
        else:
            s = f"DEREF(ARG{self.arg},{self.deref_disp:#x})"
        return s + (f"{self.delta:+#x}" if self.delta else "")


@dataclass
class MemOp:
    seg: str | None
    disp: int
    base: str | None
    index: str | None
    scale: int


def parse_mem(op: str) -> MemOp | None:
    m = MEM_RE.match(op)
    if not m:
        return None
    seg, disp, parens, base, index, scale = m.groups()
    if not parens and not seg:
        return None  # a bare immediate / jump target, not a memory operand
    return MemOp(seg, int(disp, 0) if disp else 0, canon(base) if base else None,
                 canon(index) if index else None, int(scale) if scale else 1)


def width_of(mnem: str, ops: list[str]) -> str:
    m = mnem.rstrip("q")
    if mnem.startswith("lea"):
        return "lea"
    for pfx, w in (("movzb", "1"), ("movsb", "1"), ("movzw", "2"), ("movsw", "2"), ("movsl", "4")):
        if mnem.startswith(pfx):
            return w
    if mnem[-1] in "bwlq" and len(mnem) > 2:
        return {"b": "1", "w": "2", "l": "4", "q": "8"}[mnem[-1]]
    return "?"


# ---------------------------------------------------------------- analysis


@dataclass
class Access:
    addr: int
    mnem: str
    base: str
    disp: int
    width: str
    label: str
    struct: str | None
    member: str | None


@dataclass
class FuncResult:
    name: str
    n_insns: int = 0
    mem_total: int = 0        # non-stack, non-rip memory operands
    mem_tracked: int = 0
    accesses: list[Access] = field(default_factory=list)
    gs_accesses: list[str] = field(default_factory=list)
    interior: list[str] = field(default_factory=list)
    note: str = ""


def analyse(table: BTFTypeTable, fname: str, insns: list[Insn],
            params: list[str | None] | None, pcpu_hot_addr: int,
            pcpu_struct: BTFType | None) -> FuncResult:
    res = FuncResult(fname, n_insns=len(insns))
    regs: dict[str, Val] = {r: Val("ARG", i) for i, r in enumerate(ARG_REGS)}

    def struct_of(v: Val) -> str | None:
        if v.kind == "ARG":
            return params[v.arg] if params and v.arg < len(params) else None
        if v.kind == "CUR":
            return "task_struct"
        parent = params[v.arg] if params and v.arg < len(params) else None
        st = struct_by_name(table, parent) if parent else None
        if st is None:
            return None
        tid = type_id_at(table, st, v.deref_disp)
        return pointee_struct(table, tid) if tid is not None else None

    for ins in insns:
        mn = ins.mnem
        ops = ins.ops
        mems = [(i, parse_mem(o)) for i, o in enumerate(ops)]
        mems = [(i, m) for i, m in mems if m is not None]
        is_cur_load = False
        for i, m in mems:
            # per-CPU `current`
            if m.seg == "gs":
                if m.base == "rip":
                    pc_off = (ins.addr + ins.size + m.disp) & MASK64
                elif m.base is None:
                    pc_off = m.disp & MASK64
                else:
                    pc_off = None
                if pc_off is not None:
                    rel = pc_off - pcpu_hot_addr
                    if pcpu_struct is not None and 0 <= rel < pcpu_struct.size:
                        lab = label_access(table, "pcpu_hot", rel)
                        res.gs_accesses.append(f"{ins.addr:#x} {mn} %gs:{pc_off:#x} -> {lab}")
                        if rel == 0 and mn.startswith("mov") and ops[-1].startswith("%") and i == 0:
                            is_cur_load = True
                    else:
                        res.gs_accesses.append(f"{ins.addr:#x} {mn} %gs:{pc_off:#x} -> (other percpu)")
                continue
            if m.base == "rip":
                mm = re.search(r"<init_task\+?(0x[0-9a-f]+)?>", ins.comment)
                if mm:
                    off = int(mm.group(1), 16) if mm.group(1) else 0
                    res.interior.append(f"{ins.addr:#x} {mn} init_task+{off:#x} -> {label_access(table, 'task_struct', off)}")
                continue
            if m.base in ("rsp", "rbp") and m.index is None:
                continue  # stack frame
            res.mem_total += 1
            v = regs.get(m.base) if m.base else None
            if v is None:
                continue
            res.mem_tracked += 1
            disp = m.disp + v.delta
            sname = struct_of(v)
            lab = label_access(table, sname, disp)
            if m.index:
                lab += f"[+{m.index}*{m.scale}]"
            mem_name = None
            if sname:
                st = struct_by_name(table, sname)
                f = member_at(table, st, disp) if st and 0 <= disp < st.size else None
                mem_name = f[0] if f else None
            res.accesses.append(Access(ins.addr, mn, v.base_str(), disp, width_of(mn, ops), lab, sname, mem_name))

        # ---- register state update (linear, no control flow)
        if mn.startswith("call"):
            # __fentry__ (ftrace stub) preserves every register by contract
            if "<__fentry__>" not in " ".join(ops):
                for r in CALLER_SAVED:
                    regs.pop(r, None)
            continue
        if mn.startswith("j") or mn.startswith("ret"):
            continue
        base_mn = re.sub(r"[bwlq]$", "", mn) if len(mn) > 3 else mn
        dst = ops[-1] if ops else ""
        if not dst.startswith("%") or ":" in dst:
            continue  # memory destination or no operands
        d = canon(dst)
        if base_mn in NON_WRITING or mn in NON_WRITING or mn.startswith("cmp") or mn.startswith("test"):
            continue
        src = ops[0] if len(ops) >= 2 else ""
        if mn == "movq" and src.startswith("%") and ":" not in src and canon(src) in regs:
            regs[d] = regs[canon(src)]
            continue
        if mn == "leaq":
            m = parse_mem(src)
            if m and m.base in regs and m.index is None and m.seg is None:
                regs[d] = regs[m.base].shifted(m.disp)
                continue
        if mn == "movq" and is_cur_load:
            regs[d] = Val("CUR")
            continue
        if mn == "movq":
            m = parse_mem(src)
            if m and m.seg is None and m.index is None and m.base in regs:
                v = regs[m.base]
                if v.kind == "ARG":
                    regs[d] = Val("DEREF", v.arg, v.delta + m.disp)
                    continue
        regs.pop(d, None)
    return res


# ---------------------------------------------------------------- main


def main() -> None:
    verbose = "--verbose" in sys.argv
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    path = Path(args[0] if args else "~/Downloads/kallsyms_all_n-data/vmlinux").expanduser()
    sibling = Path("~/Downloads/kallsyms_n-data/vmlinux").expanduser()
    print(f"vmlinux: {path} ({path.stat().st_size:,} bytes); sibling {sibling} exists={sibling.exists()}")

    elf = read_elf64(path)
    print(f"sections: {len(elf.sections)}; .BTF {elf.sections['.BTF'][2]:,} B; .text addr {elf.section_addr('.text'):#x} size {elf.sections['.text'][2]:,}")
    funcs = {s.name: s for s in elf.symbols if s.stype == 2 and s.name}  # STT_FUNC
    objs = {s.name: s for s in elf.symbols if s.stype == 1 and s.name}   # STT_OBJECT
    nosize = sum(1 for s in funcs.values() if s.size == 0)
    print(f"symtab: {len(elf.symbols):,} symbols, {len(funcs):,} STT_FUNC ({nosize} without size), {len(objs):,} STT_OBJECT")
    print("NOTE: in-dump kallsyms carry NO sizes; function extent must then be next-symbol-minus-this.")

    table = BTFParser().parse(elf.section_bytes(".BTF"))
    st = table.stats()
    n_func = sum(1 for t in table if t.kind == BTFKind.FUNC)
    n_proto = sum(1 for t in table if t.kind == BTFKind.FUNC_PROTO)
    n_proto_params = sum(1 for t in table if t.kind == BTFKind.FUNC_PROTO and t.params)
    print(f"BTF: {len(table):,} types; FUNC={n_func:,} FUNC_PROTO={n_proto:,} (with params: {n_proto_params:,})")

    for sym in ("pcpu_hot", "current_task", "init_task"):
        s = objs.get(sym)
        print(f"  symbol {sym}: {('%#x size %d' % (s.value, s.size)) if s else 'ABSENT'}")
    pcpu = objs.get("pcpu_hot") or objs.get("current_task")
    pcpu_struct = struct_by_name(table, "pcpu_hot")
    if pcpu_struct:
        print("  BTF struct pcpu_hot members: " + ", ".join(f"{m.name}@{m.bit_offset // 8:#x}" for m in pcpu_struct.members[:8]))

    # the contract offsets as BTF states them (ground truth to compare against)
    print("\n== contract offsets per BTF ==")
    for sname, members in CONTRACT.items():
        s = struct_by_name(table, sname)
        parts = []
        for mname in members:
            hit = btf_member_path_type(table, s, mname) if s else None
            parts.append(f"{mname}@{hit[0]:#x}" if hit else f"{mname}@ABSENT")
        print(f"  {sname}: " + " ".join(parts))

    results: dict[str, FuncResult] = {}
    for fname in FUNCTIONS:
        params = func_param_structs(table, fname)
        sym = funcs.get(fname)
        if sym is None:
            results[fname] = FuncResult(fname, note="NO SYMBOL (inlined / not emitted)")
            print(f"\n## {fname}: NO SYMBOL; BTF FUNC params={params}")
            continue
        insns = disassemble(path, sym.value, sym.value + sym.size)
        res = analyse(table, fname, insns, params, pcpu.value if pcpu else -1, pcpu_struct)
        results[fname] = res
        print(f"\n## {fname} @ {sym.value:#x} size {sym.size} insns={len(insns)} params={params}")
        if fname == "copy_process" and not verbose:
            print(f"   (large; counted only) mem operands non-stack={res.mem_total} tracked={res.mem_tracked} labelled={len(res.accesses)}")
            continue
        for a in res.accesses:
            print(f"   {a.addr:#x} | {a.mnem:8s} | {a.base:22s} | {a.disp:+#8x} | {a.width:3s} | {a.label}")
        for g in res.gs_accesses:
            print(f"   gs: {g}")
        if res.mem_total:
            print(f"   mem operands (non-stack, non-rip): {res.mem_total}, tracked {res.mem_tracked}, lost {res.mem_total - res.mem_tracked} ({100 * (res.mem_total - res.mem_tracked) / res.mem_total:.0f}%)")

    # ---- summary per contract member
    print("\n== contract member observations (via ARG/CURRENT/DEREF bases) ==")
    seen: dict[tuple[str, str], list[str]] = defaultdict(list)
    for res in results.values():
        for a in res.accesses:
            if a.struct and a.member:
                seen[(a.struct, a.member)].append(f"{res.name}:{a.mnem}:{a.disp:#x}")
    missing = []
    for sname, members in CONTRACT.items():
        for mname in members:
            obs = seen.get((sname, mname), [])
            if obs:
                print(f"  {sname}.{mname:14s} {len(obs):3d}  " + "; ".join(sorted(set(obs))[:6]) + (" ..." if len(set(obs)) > 6 else ""))
            else:
                missing.append(f"{sname}.{mname}")
    print("\n  contract members observed in NO function: " + (", ".join(missing) or "none"))
    others = sorted({k for k in seen if k[0] in CONTRACT_STRUCTS and k[1] not in CONTRACT.get(k[0], [])})
    print(f"  non-contract members of contract structs also observed ({len(others)}): " + ", ".join(f"{s}.{m}" for s, m in others))

    print("\n== per-function tracking loss ==")
    for res in results.values():
        if res.note:
            print(f"  {res.name:36s} {res.note}")
        elif res.mem_total == 0:
            print(f"  {res.name:36s} insns={res.n_insns} NO struct memory operands")
        else:
            print(f"  {res.name:36s} insns={res.n_insns:4d} mem={res.mem_total:3d} tracked={res.mem_tracked:3d} lost={100 * (res.mem_total - res.mem_tracked) / res.mem_total:3.0f}% labelled={len(res.accesses)}")

    print("\n== interior init_task references ==")
    for fname in INTERIOR_FUNCTIONS:
        sym = funcs.get(fname)
        if sym is None:
            print(f"  {fname}: NO SYMBOL")
            continue
        res = results.get(fname)
        if res is None or res.note:
            insns = disassemble(path, sym.value, sym.value + sym.size)
            res = analyse(table, fname, insns, func_param_structs(table, fname), pcpu.value if pcpu else -1, pcpu_struct)
        print(f"  {fname}: {len(res.interior)} refs")
        for r in res.interior:
            print(f"     {r}")


if __name__ == "__main__":
    main()
