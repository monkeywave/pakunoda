"""Task 0.2 spike: how many Vol3-contract members can kallsyms anchors pin?

Throwaway measurement. Reads ``init_task`` / ``init_mm`` / a few other
well-known statics from a no-BTF x86_64 image, matches every pointer-sized
word against the runtime kallsyms table (exact address, interior of a known
static, self-pointing list heads, the ``kthreadd_task`` dereference), and
compares the hits against ground-truth member offsets.

Kallsyms comes from ``KallsymsScanner`` (runtime frame, as decoded from the
image). The image VA->PA delta comes from the ``linux_banner`` hits
(``delta = kallsyms[linux_banner] - banner_phys``), each validated by
``swapper/0`` reading inside the 16 KiB at ``kallsyms[init_task] - delta``.
No ground truth is used to *locate* anything; it is used only to score.

Usage::

    python experiments/layout_spikes/anchor_spike.py <dump> \
        --gt <module.dwarf | *.isf.json> [--system-map System.map] \
        [--cache <kallsyms-cache.json>]
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import time
from bisect import bisect_right
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))

from pakunoda.arch.registry import get_arch  # noqa: E402
from pakunoda.config import PakunodaConfig  # noqa: E402
from pakunoda.core.memory_dump import MemoryDump  # noqa: E402
from pakunoda.profile_probe import max_physical_address  # noqa: E402
from pakunoda.scanners.base import ScanRegion  # noqa: E402
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner  # noqa: E402

KERNEL_VA_MIN = 0xFFFF800000000000
INIT_TASK_WINDOW = 16 * 1024

INTERIOR_ANCHORS = [
    "init_task", "init_mm", "init_cred", "init_nsproxy", "init_fs", "init_files",
    "init_signals", "init_sighand", "init_struct_pid", "init_stack", "root_task_group",
    "init_pid_ns", "init_net", "init_user_ns", "init_thread_union",
]

TASK_CONTRACT = [
    "comm", "pid", "tgid", "tasks", "real_parent", "parent", "group_leader", "mm",
    "active_mm", "cred", "real_cred", "files", "fs", "nsproxy", "signal", "sighand",
    "stack", "thread_pid|pids", "ptraced", "ptrace_entry", "children", "sibling",
    "sched_class", "sched_task_group",
]
MM_CONTRACT = [
    "pgd", "start_code", "end_code", "end_data", "brk", "start_brk", "start_stack",
    "mmlist", "user_ns", "mmap",
]
MM_ANCHOR_NAMES = [
    "swapper_pg_dir", "init_level4_pgt", "init_top_pgt", "_stext", "_text", "_etext",
    "_edata", "_end", "_brk_end", "init_user_ns", "__brk_base", "__bss_stop",
    "_sdata", "__init_begin", "__init_end",
]
BRIEF_STRUCTS = {
    "init_nsproxy": "nsproxy", "init_cred": "cred", "init_struct_pid": "pid",
    "init_files": "files_struct",
}


# --------------------------------------------------------------------------
# kallsyms + delta
# --------------------------------------------------------------------------

def scan_kallsyms(dump_path: Path, cache: Path | None) -> dict[str, Any]:
    if cache is not None and cache.exists():
        return json.loads(cache.read_text())
    arch = get_arch("x86_64")
    assert arch is not None
    t0 = time.time()
    with MemoryDump(dump_path) as dump:
        results = KallsymsScanner().scan(dump, arch, PakunodaConfig())
    best = max(results, key=lambda r: r.confidence)
    out = {
        "elapsed_s": round(time.time() - t0, 1),
        "confidence": best.confidence,
        "base_frame": best.metadata.get("base_frame"),
        "base_strategy": best.metadata.get("base_strategy"),
        "symbols": best.metadata.get("symbols") or {},
        "symbol_types": best.metadata.get("symbol_types") or {},
    }
    if cache is not None:
        cache.write_text(json.dumps(out))
    return out


def load_system_map(path: Path) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in path.read_text(errors="replace").splitlines():
        parts = line.split()
        if len(parts) == 3:
            out.setdefault(parts[2], int(parts[0], 16))
    return out


def banner_deltas(dump: MemoryDump, syms: dict[str, int]) -> list[tuple[int, int]]:
    """(delta, banner_phys) for every digit-qualified 'Linux version' hit."""
    region = [ScanRegion(start=0, end=max_physical_address(dump), alignment=1, description="banner")]
    hits = dump.scan_pattern(b"Linux version ", region, max_results=64)
    out = []
    for phys in hits:
        tail = dump.read(phys + 14, 4)
        if re.match(rb"[0-9]\.[0-9]", tail):
            out.append((syms["linux_banner"] - phys, phys))
    return out


def pick_delta(dump: MemoryDump, syms: dict[str, int]) -> tuple[int, list[str]]:
    notes = []
    for delta, phys in banner_deltas(dump, syms):
        it_phys = syms["init_task"] - delta
        try:
            blob = dump.read(it_phys, INIT_TASK_WINDOW)
        except Exception as exc:  # noqa: BLE001
            notes.append(f"banner@phys {phys:#x} delta {delta:#x}: init_task unreadable ({exc})")
            continue
        if b"swapper/0\x00" in blob:
            notes.append(f"banner@phys {phys:#x} delta {delta:#x}: swapper/0 found -> ACCEPT")
            return delta, notes
        notes.append(f"banner@phys {phys:#x} delta {delta:#x}: no swapper/0 -> reject")
    raise SystemExit("no delta validated:\n" + "\n".join(notes))


# --------------------------------------------------------------------------
# ground truth
# --------------------------------------------------------------------------

def load_gt(path: Path) -> dict[str, tuple[int | None, dict[str, int]]]:
    """struct name -> (size, {member: offset}) for the structs we score."""
    wanted = ["task_struct", "mm_struct", "nsproxy", "cred", "pid", "files_struct"]
    if path.suffix == ".json":
        isf = json.loads(path.read_text())
        out = {}
        def flat(fields: dict[str, Any], base: int = 0) -> dict[str, int]:
            res: dict[str, int] = {}
            for m, f in fields.items():
                if f.get("anonymous") and f["type"].get("kind") in ("struct", "union"):
                    res.update(flat(isf["user_types"][f["type"]["name"]]["fields"], base + f["offset"]))
                else:
                    res[m] = base + f["offset"]
            return res
        for name in wanted:
            t = isf["user_types"].get(name)
            if t:
                out[name] = (t["size"], flat(t["fields"]))
        return out
    from pakunoda.recovery.dwarfdump_profile import load_dwarfdump, struct_layout
    prof = load_dwarfdump(path)
    return {n: (struct_layout(prof, n)[0], dict(struct_layout(prof, n)[1])) for n in wanted}


# --------------------------------------------------------------------------
# word classification
# --------------------------------------------------------------------------

class Matcher:
    deref = None  # callable(va, n) -> bytes, set by main once the delta is known

    def __init__(self, syms: dict[str, int], kthreadd_val: int | None):
        by_addr: dict[int, list[str]] = {}
        for n, a in syms.items():
            by_addr.setdefault(a, []).append(n)
        self.by_addr = by_addr
        self.addrs = sorted(by_addr)
        self.syms = syms
        self.kthreadd_val = kthreadd_val

    def containing(self, w: int) -> tuple[str, int] | None:
        if w < KERNEL_VA_MIN:
            return None
        i = bisect_right(self.addrs, w) - 1
        if i < 0:
            return None
        base = self.addrs[i]
        nxt = self.addrs[i + 1] if i + 1 < len(self.addrs) else base + 1
        if base >= KERNEL_VA_MIN and base < w < min(nxt, base + 0x10000):
            names = self.by_addr[base]
            pref = [n for n in names if n in INTERIOR_ANCHORS]
            return ((pref or names)[0], w - base)
        return None

    def classify(self, o: int, w: int, base_va: int) -> str | None:
        if w == base_va + o:
            return "self:list_head.next"
        if w == base_va + o - 8:
            return "self:list_head.prev"
        if w == base_va:
            return "self"
        if w >= KERNEL_VA_MIN and w in self.by_addr:
            return "=" + "/".join(sorted(self.by_addr[w]))
        if self.kthreadd_val is not None and 0 <= w - self.kthreadd_val < 0x4000:
            k = w - self.kthreadd_val
            return f"kthreadd_task->+{k:#x}"
        if self.deref is not None and KERNEL_VA_MIN <= w < 0xFFFFFFFF80000000:
            try:
                nxt, prv = struct.unpack("<QQ", self.deref(w, 16))
            except Exception:  # noqa: BLE001
                nxt = prv = -1
            if prv == base_va + o:
                return "list:next(node.prev->here)"
            if nxt == base_va + o - 8:
                return "list:prev(node.next->here)"
        inside = self.containing(w)
        if inside is not None:
            name, k = inside
            tag = "in" if name in INTERIOR_ANCHORS else "in?"
            return f"{tag}:{name}+{k:#x}"
        if w >= KERNEL_VA_MIN:
            return "kptr?"
        return None


def words(blob: bytes) -> list[tuple[int, int]]:
    n = len(blob) // 8
    return list(zip(range(0, n * 8, 8), struct.unpack_from(f"<{n}Q", blob)))


# --------------------------------------------------------------------------
# report
# --------------------------------------------------------------------------

def member_hit(table: dict[int, str], off: int, size: int) -> list[str]:
    return [f"+{o - off:#x}:{table[o]}" for o in range(off, off + max(size, 8), 8) if o in table]


def score_struct(name: str, gt: tuple[int | None, dict[str, int]], contract: list[str],
                 table: dict[int, str], raw: dict[int, int]) -> tuple[int, int, int]:
    size, offs = gt
    # how many offsets carry each tag, to judge uniqueness
    tag_offsets: dict[str, list[int]] = {}
    for o, tag in table.items():
        tag_offsets.setdefault(tag, []).append(o)
    print(f"\n  GT comparison for {name} (size {size}):")
    print(f"  {'member':18} {'gtoff':>7}  hit  uniqueness")
    uniq = ambig = unpinned = 0
    for m in contract:
        alt = [x for x in m.split("|") if x in offs]
        if not alt:
            print(f"  {m:18} {'-':>7}  (not in GT)")
            continue
        mm = alt[0]
        off = offs[mm]
        if mm == "comm":
            hits = ["+0x0:str:swapper/0"]
            table = {**table, off: "str:swapper/0"}
            tag_offsets["str:swapper/0"] = [off]
        else:
            hits = member_hit(table, off, 0x48 if mm == "pids" else 16 if mm in (
                "tasks", "mmlist", "children", "sibling", "ptraced", "ptrace_entry") else 8)
        if not hits:
            unpinned += 1
            verdict = "NOT PINNED"
            val = raw.get(off, 0)
            extra = f" (word={val:#x})"
        else:
            hit_off = next(o for o in range(off, off + 0x48, 8) if o in table)
            tag = table[hit_off]
            if tag in ("self:list_head.prev", "list:prev(node.next->here)"):
                hit_off, tag = hit_off - 8, tag.replace("prev(node.next", "next(node.prev").replace("head.prev", "head.next")
            others = sorted(set(tag_offsets.get(tag, [])) | {hit_off})
            if len(others) == 1:
                uniq += 1
                verdict = "UNIQUE"
            else:
                ambig += 1
                order = ["%#x" % o for o in others]
                verdict = f"AMBIG ordinal {others.index(hit_off) + 1}/{len(others)} at {order}"
            extra = ""
        print(f"  {mm:18} {off:#7x}  {' '.join(hits) or '-'}  {verdict}{extra}")
    print(f"  => pinned-unique {uniq} / pinned-with-ordinal-ambiguity {ambig} / not pinned {unpinned}")
    return uniq, ambig, unpinned


def analyse_struct(label: str, blob: bytes, base_va: int, size: int | None, matcher: Matcher,
                   gt_members: dict[str, int], verbose: bool = True) -> tuple[dict[int, str], dict[int, int]]:
    inv = {v: k for k, v in gt_members.items()}  # offset -> member (first wins)
    for k, v in gt_members.items():
        inv.setdefault(v, k)
    limit = size or len(blob)
    table: dict[int, str] = {}
    raw: dict[int, int] = {}
    kptr = total = 0
    print(f"\n== {label} @ va {base_va:#x} (GT size {size}) ==")
    for o, w in words(blob):
        if o >= limit:
            break
        total += 1
        raw[o] = w
        if w >= KERNEL_VA_MIN:
            kptr += 1
        tag = matcher.classify(o, w, base_va)
        if tag is None or tag == "kptr?":
            continue
        table[o] = tag
        if verbose:
            gm = gt_member_at(gt_members, o)
            print(f"  {o:#6x}  {w:#018x}  {tag:40}  gt={gm}")
    print(f"  kernel-pointer density: {kptr}/{total} words ({100 * kptr / max(total, 1):.1f}%), "
          f"{len(table)} anchored")
    return table, raw


def gt_member_at(members: dict[str, int], o: int) -> str:
    best = None
    for m, off in members.items():
        if off <= o and (best is None or off > members[best]):
            best = m
    if best is None:
        return "?"
    d = o - members[best]
    return best if d == 0 else f"{best}+{d:#x}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dump", type=Path)
    ap.add_argument("--gt", type=Path, required=True)
    ap.add_argument("--system-map", type=Path)
    ap.add_argument("--cache", type=Path)
    args = ap.parse_args()

    ks = scan_kallsyms(args.dump, args.cache)
    syms: dict[str, int] = {k: int(v) for k, v in ks["symbols"].items()}
    print(f"kallsyms: {len(syms)} symbols, confidence {ks['confidence']}, "
          f"base_frame={ks['base_frame']}, strategy={ks['base_strategy']}, "
          f"scan {ks.get('elapsed_s')}s")
    if args.system_map:
        smap = load_system_map(args.system_map)
        common = [n for n in syms if n in smap]
        same = sum(1 for n in common if syms[n] == smap[n])
        shift = syms["_text"] - smap["_text"] if "_text" in syms and "_text" in smap else None
        print(f"System.map: {len(smap)} symbols, {len(common)} common, {same} identical addresses, "
              f"_text slide kallsyms-System.map = {shift:#x}" if shift is not None else "")
    gt = load_gt(args.gt)

    with MemoryDump(args.dump) as dump:
        delta, notes = pick_delta(dump, syms)
        for n in notes:
            print("  " + n)
        print(f"image delta (va - phys) = {delta:#x}")

        def read_va(va: int, n: int) -> bytes:
            return dump.read(va - delta, n)

        kthreadd_val = None
        if "kthreadd_task" in syms:
            kthreadd_val = struct.unpack("<Q", read_va(syms["kthreadd_task"], 8))[0]
            print(f"kthreadd_task value = {kthreadd_val:#x} (= init_task + {kthreadd_val - syms['init_task']:#x})")
        matcher = Matcher(syms, kthreadd_val)
        pob = 0xFFFF880000000000
        if "page_offset_base" in syms:
            pob = struct.unpack("<Q", read_va(syms["page_offset_base"], 8))[0]
        print(f"page_offset_base = {pob:#x} ({'symbol' if 'page_offset_base' in syms else 'assumed'})")
        Matcher.deref = staticmethod(lambda va, n: dump.read(va - pob, n))

        # ---- init_task ----
        it_va = syms["init_task"]
        it_size, it_members = gt["task_struct"]
        blob = read_va(it_va, INIT_TASK_WINDOW)
        comm_off = blob.find(b"swapper/0\x00")
        print(f"\n'swapper/0' at init_task+{comm_off:#x} (GT comm={it_members.get('comm'):#x})")
        table, raw = analyse_struct("init_task", blob, it_va, it_size, matcher, it_members)
        zeros = []
        for o in range(comm_off - 4, max(comm_off - 0x200, 0), -4):
            if struct.unpack_from("<I", blob, o)[0] == 0 and (o & ~7) not in table:
                zeros.append(o)
        pid_off, tgid_off = it_members.get("pid"), it_members.get("tgid")
        print(f"\nzero u32s (not in an anchored word) in the 0x200 bytes before comm: {len(zeros)}; "
              f"nearest to comm: {['%#x' % z for z in zeros[:6]]}; "
              f"GT pid={pid_off:#x} is #{zeros.index(pid_off) + 1 if pid_off in zeros else '?'} "
              f"from comm backwards, tgid={tgid_off:#x} is #{zeros.index(tgid_off) + 1 if tgid_off in zeros else '?'}")
        # second-order: dereference direct-map pointers through page_offset_base
        second: dict[int, str] = {}
        targets = {"tasks.next?": raw.get(it_members.get("tasks", -1)), "kthreadd_task": kthreadd_val}
        for lbl, tva in targets.items():
            if not tva or tva < KERNEL_VA_MIN:
                continue
            try:
                child = dump.read(tva - pob, INIT_TASK_WINDOW)
            except Exception as exc:  # noqa: BLE001
                print(f"  2nd-order {lbl} @ {tva:#x}: unreadable ({exc})")
                continue
            print(f"\n  2nd-order: words in the 16 KiB at {lbl}={tva:#x} (phys {tva - pob:#x}) that point into init_task:")
            for o, w in words(child):
                if o >= (it_size or INIT_TASK_WINDOW) + 0x1000:
                    break
                k = w - it_va
                if 0 <= k < (it_size or INIT_TASK_WINDOW):
                    rel = o - k
                    print(f"    child+{o:#x} -> init_task+{k:#x}  (child_off - k = {rel:#x}; gt init_task+{k:#x}={gt_member_at(it_members, k)})")
                    second.setdefault(k, f"2nd:{lbl}+{o:#x}->+{k:#x}")
                elif w == tva:
                    print(f"    child+{o:#x} -> self (child base)   gt={gt_member_at(it_members, o)}")
        for k, tag in second.items():
            if k:
                table.setdefault(k, tag)
        counts_task = score_struct("task_struct", gt["task_struct"], TASK_CONTRACT, table, raw)
        contract_offs = {it_members[m] for c in TASK_CONTRACT for m in c.split("|") if m in it_members}
        print("\n  anchored words at NON-contract offsets of init_task:")
        for o, tag in sorted(table.items()):
            if o not in contract_offs and not (o - 8 in contract_offs and tag.endswith("prev")):
                print(f"    {o:#6x} {tag:40} gt={gt_member_at(it_members, o)}")
        beyond = [(o, matcher.classify(o, w, it_va)) for o, w in words(blob) if o >= (it_size or 0)]
        beyond = [(o, t) for o, t in beyond if t and t != "kptr?"]
        print(f"  (anchored words beyond sizeof(task_struct) in the 16 KiB window: {len(beyond)})")

        # ---- init_mm ----
        mm_va = syms["init_mm"]
        mm_size, mm_members = gt["mm_struct"]
        mm_blob = read_va(mm_va, mm_size or 2048)
        mm_matcher = Matcher({n: syms[n] for n in MM_ANCHOR_NAMES if n in syms} | syms, None)
        mtable, mraw = analyse_struct("init_mm", mm_blob, mm_va, mm_size, mm_matcher, mm_members)
        counts_mm = score_struct("mm_struct", gt["mm_struct"], MM_CONTRACT, mtable, mraw)
        print("  mm_struct ulong members vs anchors (non-pointer-typed, matched by value):")
        for m in ("start_code", "end_code", "end_data", "brk", "start_brk", "start_stack"):
            if m in mm_members:
                v = mraw.get(mm_members[m], 0)
                print(f"    {m:12} {v:#x} -> {matcher.by_addr.get(v) or (matcher.containing(v) if v else None)}")

        # ---- brief: other statics ----
        for sym, tname in BRIEF_STRUCTS.items():
            if sym not in syms or tname not in gt:
                continue
            s_size, s_members = gt[tname]
            sblob = read_va(syms[sym], s_size or 512)
            analyse_struct(sym, sblob, syms[sym], s_size, matcher, s_members)

    print("\nSUMMARY task_struct (unique/ambig/unpinned):", counts_task,
          " mm_struct:", counts_mm)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
