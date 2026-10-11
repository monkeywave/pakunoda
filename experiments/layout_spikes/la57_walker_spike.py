"""Class B spike: the walker self-test on the two 8.5 GB LA57 x86_64 images.

Read-only. Takes the delta and pgd_phys the layout leg recorded in the sweep's
``merged.json``, reads the vmcoreinfo note straight out of the dump, prints
the physical extent, the note's own delta (``__START_KERNEL_map - phys_base``),
``phys(swapper_pg_dir)`` under each, and runs ``PageTableWalker.self_test`` at
4 and at 5 levels on ``_stext``'s known mapping.

Usage::  python la57_walker_spike.py <merged.json> [<merged.json> ...]
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from pakunoda.arch.registry import get_arch  # noqa: E402
from pakunoda.core.memory_dump import MemoryDump  # noqa: E402
from pakunoda.core.pagetable import PageTableWalker  # noqa: E402
from pakunoda.scanners.base import ScanRegion  # noqa: E402

START_KERNEL_MAP = 0xFFFFFFFF80000000
M64 = (1 << 64) - 1


def note_from(dump: MemoryDump) -> dict[str, int]:
    regions = [ScanRegion(start=lo, end=hi, alignment=1, description="n") for lo, hi in dump.format.physical_ranges()]
    for hit in dump.scan_pattern(b"SYMBOL(swapper_pg_dir)=", regions, max_results=16):
        blob = dump.read(max(0, hit - 1024), 12288)
        facts: dict[str, int] = {}
        for m in re.finditer(rb"(SYMBOL|NUMBER|KERNELOFFSET|PAGESIZE)\(?([A-Za-z0-9_]*)\)?=(-?[0-9a-fA-F]+)\n", blob):
            key = (m.group(2) or m.group(1)).decode()
            base = 16 if m.group(1) in (b"SYMBOL", b"KERNELOFFSET") else 10
            try:
                facts[key] = int(m.group(3), base)
            except ValueError:
                pass
        if "phys_base" in facts and "_stext" in facts:
            return facts
        print("   (note candidate at %#x lacked phys_base/_stext: %s)" % (hit, sorted(facts)[:12]))
    return {}


def main() -> int:
    arch = get_arch("x86_64")
    assert arch is not None
    for merged in map(Path, sys.argv[1:]):
        m = json.loads(merged.read_text())
        dump_path = Path(m["dump"]).expanduser()
        reads = m["leg"]["reads"]
        delta_leg = reads["image"]["va_pa_delta"]
        pgd_leg = reads["walker"]["pgd_phys"]
        print(f"== {merged.parent.name}: {dump_path.name} ({dump_path.stat().st_size / 2**30:.2f} GiB file)")
        with MemoryDump(dump_path) as dump:
            ranges = dump.format.physical_ranges()
            print("   physical ranges: " + ", ".join("[%#x,%#x)" % (lo, hi) for lo, hi in ranges))
            note = note_from(dump)
            l5 = note.get("pgtable_l5_enabled")
            phys_base = note.get("phys_base")
            delta_note = (START_KERNEL_MAP - phys_base) & M64 if phys_base is not None else None
            print(f"   note: pgtable_l5_enabled={l5} phys_base={phys_base:#x} KERNELOFFSET={note.get('KERNELOFFSET', 0):#x} "
                  f"swapper_pg_dir={note.get('swapper_pg_dir', 0):#x} _stext={note.get('_stext', 0):#x}")
            print(f"   delta(leg, init_task-derived)={delta_leg:#x}  delta(note, STARTMAP-phys_base)={delta_note:#x}  "
                  f"equal={delta_leg == delta_note}")
            pgd_note = (note["swapper_pg_dir"] - delta_note) & M64
            stext_phys = (note["_stext"] - delta_leg) & M64
            in_ram = any(lo <= pgd_leg < hi for lo, hi in ranges)
            print(f"   phys(swapper_pg_dir): leg={pgd_leg:#x} note={pgd_note:#x} in-RAM={in_ram}; "
                  f"phys(_stext)={stext_phys:#x}")
            for va_bits in (48, 57):
                fmt = arch.paging_format(va_bits=va_bits)
                assert fmt is not None
                for pgd in dict.fromkeys((pgd_leg, pgd_note)):
                    w = PageTableWalker(dump=dump, fmt=fmt, pgd_phys=pgd, endian=arch.endianness.value)
                    ok = w.self_test(note["_stext"], stext_phys)
                    walked = w.walk(note["_stext"])
                    print(f"   levels={fmt.levels} pgd={pgd:#x}: self_test(_stext)={ok} walk(_stext)="
                          f"{None if walked is None else hex(walked)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
