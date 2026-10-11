"""Class A spike: why the ``mm``/``active_mm`` rule withholds, and what discriminates.

Read-only. Reuses ``population_acceptance`` for kallsyms (cached), GT loading,
``init_task`` placement and the Tier A / Tier B reads, then enumerates the
slots that survive the *current* mm invariant, names them from GT, dumps
their statistics over the ring and evaluates candidate discriminators.

Usage::

    python experiments/layout_spikes/mm_discriminator_spike.py <dump> --gt <isf> \
        [--arch x86_64|aarch64] [--va-bits N]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "src"))

from population_acceptance import (  # noqa: E402
    ANCHOR_MEMBERS, CACHE_DIR, load_gt, place_init_task, scan_kallsyms,
)

from pakunoda.arch.registry import get_arch  # noqa: E402
from pakunoda.core.memory_dump import MemoryDump  # noqa: E402
from pakunoda.recovery.layout import population as pop  # noqa: E402
from pakunoda.recovery.layout.reads import image_reads_for, walker_reads_for  # noqa: E402

PAGE = 4096


def flatten_all(isf: dict[str, Any], name: str, base: int = 0) -> dict[str, int]:
    out: dict[str, int] = {}
    for member, field in isf["user_types"][name]["fields"].items():
        kind = field["type"].get("kind")
        off = base + field["offset"]
        if field.get("anonymous") and kind in ("struct", "union"):
            out.update(flatten_all(isf, field["type"]["name"], off))
        else:
            out[member] = off
    return out


def names_at(layout: dict[str, int], off: int) -> str:
    return ",".join(sorted(m for m, o in layout.items() if o == off)) or "?"


def member_type(isf: dict[str, Any], name: str, member: str) -> str:
    for m, f in isf["user_types"][name]["fields"].items():
        if m == member:
            return json.dumps(f["type"])[:70]
    return "(anon)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dump", type=Path)
    ap.add_argument("--gt", type=Path, required=True)
    ap.add_argument("--arch", default="x86_64")
    ap.add_argument("--va-bits", type=int, default=None)
    args = ap.parse_args()
    arch = get_arch(args.arch)
    assert arch is not None, args.arch
    ks = scan_kallsyms(args.dump, arch, CACHE_DIR / f"{args.dump.stem}.kallsyms.json")
    syms = {k: int(v) for k, v in ks["symbols"].items()}
    gt = load_gt(args.gt)
    isf = json.loads(args.gt.read_text())
    ts_layout = flatten_all(isf, "task_struct")
    mm_layout = flatten_all(isf, "mm_struct")
    pgd_off = mm_layout["pgd"]
    anchors = {("task_struct", m): gt["task_struct"][m] for m in ANCHOR_MEMBERS}
    print(f"== {args.dump.name} ({args.arch}); kallsyms {len(syms)}; GT mm={gt['task_struct']['mm']:#x} "
          f"active_mm={gt['task_struct']['active_mm']:#x} mm_struct.pgd={pgd_off:#x} "
          f"mm_users={mm_layout.get('mm_users')} mm_count={mm_layout.get('mm_count')}")
    with MemoryDump(args.dump) as dump:
        phys, how = place_init_task(dump, arch, syms, gt["task_struct"])
        image, a_rep = image_reads_for(dump, arch, syms, phys)
        assert image is not None, a_rep
        walker, b_rep = walker_reads_for(image, syms, phys, va_bits=args.va_bits)
        assert walker is not None, b_rep
        print(f"init_task phys {phys:#x} ({how}); delta {a_rep.va_pa_delta:#x}; dtb {b_rep.dtb_symbol} "
              f"@ {b_rep.pgd_phys:#x} levels {b_rep.levels}")
        t0 = time.time()
        ring = pop._build_ring(walker, arch, syms, anchors, None)
        assert not isinstance(ring, str), ring
        refusals: list[str] = []
        ring = pop._claim_all(ring, pop._pin_pid_tgid(ring, anchors, refusals))
        ptr = arch.pointer_size
        survivors = [p for p in ring.slots(ptr)
                     if ring.free(p, 2 * ptr) and pop._mm_trio_matches(ring, p)
                     and pop._mm_population_holds(ring, p)]
        print(f"ring {len(ring.tasks)} tasks (walk {ring.ring_size}); current rule survivors: "
              f"{[hex(p) for p in survivors]}  ({time.time() - t0:.1f}s)")
        swapper_page = dump.read(b_rep.pgd_phys, PAGE)
        init_mm = syms.get("init_mm")
        if init_mm is not None:
            v = walker.ptr(init_mm + pgd_off)
            print(f"init_mm+pgd ({init_mm:#x}+{pgd_off:#x}) -> {v:#x}; swapper_pg_dir VA "
                  f"{syms.get('swapper_pg_dir', syms.get('init_top_pgt', 0)):#x}; "
                  f"translate -> {walker.translate(v) if v else None}")
        values_by_slot: dict[int, set[int]] = {}
        for p in survivors:
            mms = [ring.ptr(t, p) for t in ring.tasks]
            acts = [ring.ptr(t, p + ptr) for t in ring.tasks]
            values_by_slot[p] = set(mms) - {0}
        for p in survivors:
            mms = [ring.ptr(t, p) for t in ring.tasks]
            acts = [ring.ptr(t, p + ptr) for t in ring.tasks]
            n = len(mms)
            null = sum(1 for m in mms if m == 0)
            eq = sum(1 for m, a in zip(mms, acts) if m == a)
            distinct = set(mms) - {0}
            others = set().union(*(v for q, v in values_by_slot.items() if q != p)) if len(survivors) > 1 else set()
            overlap = len(distinct & others)
            trio = {k: (ring.ptr(getattr(ring, k), p), ring.ptr(getattr(ring, k), p + ptr))
                    for k in ("init", "pid1", "kthreadd")}
            print(f"\n-- slot {p:#x}: GT '{names_at(ts_layout, p)}' / +{ptr}: '{names_at(ts_layout, p + ptr)}'"
                  f"  types {member_type(isf, 'task_struct', names_at(ts_layout, p).split(',')[0])}")
            print(f"   n={n} NULL={null} ({null / n:.2f}) equal={eq} ({eq / n:.2f}) distinct={len(distinct)} "
                  f"overlap-with-other-candidates={overlap}")
            print("   trio: " + ", ".join(f"{k}=({a:#x},{b:#x})" for k, (a, b) in trio.items()))
            self_ref = sum(1 for t in ring.tasks if ring.ptr(t, p) and ring.ptr(t, p) == t.va + p)
            inside = sum(1 for t in ring.tasks for v in (ring.ptr(t, p), ring.ptr(t, p + ptr))
                         if v and t.va <= v < t.va + ring.limit)
            print(f"   R2 self-referential words (== task+{p:#x}): {self_ref}/{n}; words inside own task_struct window: {inside}")
            # Discriminator 1: pid1.active == pid1.mm (non-NULL)
            d1 = trio["pid1"][0] != 0 and trio["pid1"][0] == trio["pid1"][1]
            # Discriminator 2: pointee pgd word is a page-aligned kernel VA that translates to RAM
            pg_ok = pg_total = half_eq = valid_desc = 0
            for mm in sorted(distinct):
                pg_total += 1
                pgd = walker.ptr(mm + pgd_off)
                if not pgd or pgd % PAGE or not arch.is_kernel_va(pgd):
                    continue
                ph = walker.translate(pgd)
                if ph is None or ph % PAGE:
                    continue
                try:
                    page = dump.read(ph, PAGE)
                except Exception:  # noqa: BLE001
                    continue
                pg_ok += 1
                half_eq += page[PAGE // 2:] == swapper_page[PAGE // 2:]
                valid_desc += any(int.from_bytes(page[i:i + 8], "little") & 1 for i in range(0, PAGE, 8))
            print(f"   D1 pid1.active==pid1.mm: {d1}")
            print(f"   D2 pgd-shape: {pg_ok}/{pg_total} pointees have page-aligned kernel-VA pgd that "
                  f"translates; kernel-half == swapper: {half_eq}/{pg_total}; >=1 valid desc: {valid_desc}/{pg_total}")
            # Where do the non-NULL values live? (same population check)
            kinds = {}
            for mm in distinct:
                kinds[("image" if image.phys(mm) is not None else "other")] = kinds.get(("image" if image.phys(mm) is not None else "other"), 0) + 1
            print(f"   value regions: {kinds}; sample values {[hex(v) for v in sorted(distinct)[:3]]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
