#!/usr/bin/env python3
"""Derive the ``sys_ni_syscall`` slot sets of the real ``sys_call_table``s.

For every dump with a dwarf2json ground-truth ISF (``<stem>.gt.isf.json``)
this reads the **live** ``sys_call_table`` out of the image and reports the
table length, the slots that hold the "ni" value, and the first 32 bytes of
the ni stub. It then intersects the ni-slot sets per architecture (and per
version bucket) to propose a pinned slot set a structural locator can test,
and measures how often the decoy tables (``x32_``/``ia32_``/``compat_``)
satisfy that pinned set.

Method (banner-anchored physical contiguity, no pipeline run):

1. Load the GT ISF; take ``linux_banner`` (address + ``constant_data``),
   ``sys_call_table``, the decoy tables, ``_stext``/``_etext`` and the ni
   stub candidates (``__x64_sys_ni_syscall``, ``__arm64_sys_ni_syscall``,
   ``sys_ni_syscall``), all in the **link** frame.
2. Find the exact GT banner bytes in the dump file and convert each file
   offset to a **physical** address through ``MemoryDump``'s format adapter
   (LiME/ELF/raw). The kernel image is physically contiguous on x86_64 and
   arm64, so ``phys(V) = banner_phys + (V - V_banner)`` for every link-frame
   ``V`` inside the image.
3. Read the table at that physical address. Its entries are **runtime** VAs.
   ``N`` is the most frequent entry; ``shift = N - V_ni`` for the GT ni
   symbol. A banner hit is accepted only if the shift is page aligned and
   slot 0 equals the GT ``read`` handler plus the shift (self-verifying; a
   mismatched GT, a decoy banner copy or a non-image banner all fail here).
4. The table length is taken from content: the run of entries from slot 0
   that are runtime text pointers (``[_stext, _etext) + shift``), bounded by
   the next GT symbol after the table.

The dumps' GT ISFs carry ``count: 0`` for these arrays, so the GT supplies no
length. Run with ``python -I`` (dumps are untrusted data); ``src/`` is put on
``sys.path`` explicitly because ``-I`` ignores ``PYTHONPATH``.

Usage::

    python -I experiments/derive_ni_slots.py --out ni_slots.json [--stems STEM ...]
"""
from __future__ import annotations

import argparse
import base64
import bisect
import json
import mmap
import re
import struct
import sys
import time
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
if str(REPO / "src") not in sys.path:
    sys.path.insert(0, str(REPO / "src"))

from pakunoda.recovery.fingerprints import (  # noqa: E402 -- needs src/ on sys.path
    PinnedSlots,
    slot_set,
)

ACQUIRED = REPO / "experiments" / "dumps" / "acquired"

#: ``(dump file, arch, gt isf file or None for ``<stem>.gt.isf.json``)``.
DEFAULT_DUMPS: tuple[tuple[str, str, str | None], ...] = (
    ("ubuntu-20.04_5.4.0-216-generic.lime", "x86_64", None),
    ("debian-11_5.10.0-36-amd64.lime", "x86_64", None),
    ("ubuntu-22.04_6.1.128-pakunoda-nokallsyms.lime", "x86_64", None),
    ("ubuntu-24.04_6.8.0-52-generic.lime", "x86_64", None),
    ("fedora-41_6.11.4-301.fc41.x86_64.lime", "x86_64", None),
    ("ubuntu-22.04_5.15.0-131-generic.lime", "aarch64", None),
    ("debian-12_6.1.0-28-arm64.lime", "aarch64", None),
    ("fedora-40_6.8.5-301.fc40.aarch64.lime", "aarch64", None),
    ("ubuntu-24.04-arm64_6.8.0-106-generic_lime.lime", "aarch64",
     "ubuntu-24.04-arm64_6.8.0-106-generic.gt.isf.json"),
)

NI_NAMES = {"x86_64": ("__x64_sys_ni_syscall", "sys_ni_syscall"),
            "aarch64": ("__arm64_sys_ni_syscall", "sys_ni_syscall")}
#: The handler of syscall 0: ``read`` on x86_64, ``io_setup`` on the asm-generic table.
READ_NAMES = {"x86_64": ("__x64_sys_read", "sys_read"),
              "aarch64": ("__arm64_sys_io_setup", "sys_io_setup")}
DECOY_TABLES = {"x86_64": ("x32_sys_call_table", "ia32_sys_call_table"),
                "aarch64": ("compat_sys_call_table",)}
X32_DISCRIMINATOR_SLOTS = (13, 15, 16, 19, 20, 59, 101)
MAX_SLOTS = 1024
STUB_BYTES = 32
PAGE = 0x1000


# --------------------------------------------------------------------------
# pure helpers
# --------------------------------------------------------------------------
def parse_version(banner: str) -> tuple[int, ...]:
    """``(major, minor, patch)`` from a ``Linux version X.Y.Z...`` banner."""
    match = re.search(r"Linux version (\d+)\.(\d+)(?:\.(\d+))?", banner)
    if not match:
        return ()
    return tuple(int(g) for g in match.groups() if g is not None)


def most_common_value(values: Sequence[int]) -> int | None:
    """Most frequent entry; the lowest value wins a tie (deterministic)."""
    if not values:
        return None
    counts = Counter(values)
    best = max(counts.values())
    return min(v for v, c in counts.items() if c == best)


def table_length(values: Sequence[int], text_lo: int, text_hi: int) -> int:
    """Number of leading entries that are text pointers in ``[lo, hi)``."""
    for index, value in enumerate(values):
        if not text_lo <= value < text_hi:
            return index
    return len(values)


def ni_slots(values: Sequence[int], ni_value: int, length: int) -> list[int]:
    """Slots ``< length`` whose entry equals *ni_value*."""
    return [i for i, v in enumerate(values[:length]) if v == ni_value]


def compact_ranges(slots: Iterable[int]) -> str:
    """``[1, 2, 3, 7]`` -> ``"1-3,7"``."""
    ordered = sorted(set(slots))
    parts: list[str] = []
    start = prev = None
    for slot in ordered:
        if prev is not None and slot == prev + 1:
            prev = slot
            continue
        if start is not None:
            parts.append(str(start) if start == prev else f"{start}-{prev}")
        start = prev = slot
    if start is not None:
        parts.append(str(start) if start == prev else f"{start}-{prev}")
    return ",".join(parts)


def hit_rate(values: Sequence[int], ni_value: int, pinned: Iterable[int]) -> dict[str, Any]:
    """How many *pinned* slots (in range of *values*) hold *ni_value*."""
    in_range = [s for s in pinned if s < len(values)]
    hits = sum(1 for s in in_range if values[s] == ni_value)
    return {"pinned_in_range": len(in_range), "hits": hits,
            "rate": round(hits / len(in_range), 4) if in_range else None}


def shift_explains_table(values: Sequence[int], shift: int, ni_link: int,
                         text: tuple[int, int]) -> bool:
    """*shift* (slot 0 minus GT ``read``) is page aligned and the most frequent
    text-pointer entry of the table is the GT ni stub plus *shift*."""
    if shift % PAGE:
        return False
    length = table_length(values, text[0] + shift, text[1] + shift)
    return length > 0 and most_common_value(values[:length]) == ni_link + shift


def version_label(version: Sequence[int]) -> str:
    return ".".join(str(v) for v in version)


def summarize_arch(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Intersection / union / version-dependent slots across *records*.

    Each record needs ``version`` (tuple), ``length`` and ``ni_slots``. A slot
    is version-dependent when it is ni in some records and a real handler in
    others that are long enough to contain it.
    """
    if not records:
        return {}
    sets = [set(r["ni_slots"]) for r in records]
    common_len = min(r["length"] for r in records)
    always = set.intersection(*sets)
    union = set.union(*sets)
    dependent: dict[str, Any] = {}
    for slot in sorted(union - always):
        ni_in = [version_label(r["version"])
                 for r, s in zip(records, sets, strict=True) if slot in s]
        real_in = [version_label(r["version"]) for r, s in zip(records, sets, strict=True)
                   if slot not in s and slot < r["length"]]
        if real_in:
            dependent[str(slot)] = {"ni_in": ni_in, "handler_in": real_in}
    return {"versions": [version_label(r["version"]) for r in records],
            "min_length": common_len,
            "always_ni": sorted(always), "always_ni_compact": compact_ranges(always),
            "always_ni_count": len(always),
            "always_ni_below_min_length": sorted(s for s in always if s < common_len),
            "union_compact": compact_ranges(union),
            "version_dependent": dependent}


def bucket_summaries(records: Sequence[Mapping[str, Any]],
                     thresholds: Sequence[tuple[int, int]]) -> dict[str, Any]:
    """``summarize_arch`` over records with ``version >= threshold``."""
    out: dict[str, Any] = {}
    for threshold in thresholds:
        chosen = [r for r in records if tuple(r["version"][:2]) >= threshold]
        if chosen:
            out[f">={threshold[0]}.{threshold[1]}"] = summarize_arch(chosen)
    return out


def reverse_symbols(symbols: Mapping[str, Any], lo: int, hi: int) -> dict[int, list[str]]:
    """``{address: [names]}`` for GT symbols in ``[lo, hi)``."""
    out: dict[int, list[str]] = {}
    for name, entry in symbols.items():
        address = entry.get("address") if isinstance(entry, Mapping) else None
        if isinstance(address, int) and lo <= address < hi:
            out.setdefault(address, []).append(name)
    return out


def next_symbol_after(sorted_addresses: Sequence[int], address: int) -> int | None:
    """Lowest GT address strictly above *address*."""
    index = bisect.bisect_right(sorted_addresses, address)
    return sorted_addresses[index] if index < len(sorted_addresses) else None


# --------------------------------------------------------------------------
# impure: dump reading
# --------------------------------------------------------------------------
def gt_address(symbols: Mapping[str, Any], name: str) -> int | None:
    entry = symbols.get(name)
    address = entry.get("address") if isinstance(entry, Mapping) else None
    return address if isinstance(address, int) and address else None


def first_address(symbols: Mapping[str, Any], names: Sequence[str]) -> tuple[str, int]:
    """First of *names* the GT places; KeyError when none is (the dump is skipped)."""
    for name in names:
        address = gt_address(symbols, name)
        if address is not None:
            return name, address
    raise KeyError(f"GT ISF places none of {list(names)}")


def required(symbols: Mapping[str, Any], name: str) -> int:
    return first_address(symbols, (name,))[1]


def text_range(symbols: Mapping[str, Any]) -> tuple[int, int]:
    return required(symbols, "_stext"), required(symbols, "_etext")


def find_banner_physicals(path: Path, banner: bytes, dump: Any, limit: int = 64) -> list[int]:
    with open(path, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        hits: list[int] = []
        start = 0
        while len(hits) < limit:
            offset = mm.find(banner, start)
            if offset < 0:
                break
            hits.append(dump.format.file_offset_to_physical(offset))
            start = offset + 1
    return hits


def read_pointers(dump: Any, phys: int, count: int, endian: str = "<") -> list[int]:
    data = dump.read(phys, count * 8)
    return list(struct.unpack(f"{endian}{len(data) // 8}Q", data[: len(data) // 8 * 8]))


def disassemble(code: bytes, arch: str, address: int) -> list[str]:
    try:
        import capstone
    except ImportError:
        return []
    if arch == "x86_64":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    else:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    return [f"{i.address:#x}: {i.mnemonic} {i.op_str}".strip()
            for i in md.disasm(code, address)]


class Anchor:
    """Link-frame -> physical translation for one kernel image."""

    def __init__(self, banner_phys: int, banner_link: int, shift: int) -> None:
        self.banner_phys, self.banner_link, self.shift = banner_phys, banner_link, shift

    def phys(self, link: int) -> int:
        return self.banner_phys + (link - self.banner_link)


def locate_anchor(dump: Any, hits: Sequence[int], gt: Mapping[str, Any],
                  arch: str) -> tuple[Anchor | None, list[dict[str, Any]]]:
    symbols = gt["symbols"]
    banner_link = required(symbols, "linux_banner")
    table_link = required(symbols, "sys_call_table")
    _, ni_link = first_address(symbols, NI_NAMES[arch])
    _, read_link = first_address(symbols, READ_NAMES[arch])
    text = text_range(symbols)
    tried: list[dict[str, Any]] = []
    for hit in hits:
        values = read_pointers(dump, hit + (table_link - banner_link), MAX_SLOTS)
        if not values:
            continue
        shift = values[0] - read_link
        ok = shift_explains_table(values, shift, ni_link, text)
        tried.append({"banner_phys": hex(hit), "shift": hex(shift), "accepted": ok})
        if ok:
            return Anchor(hit, banner_link, shift), tried
    return None, tried


def describe_table(dump: Any, anchor: Anchor, symbols: Mapping[str, Any], name: str,
                   text: tuple[int, int], sorted_addrs: Sequence[int],
                   ni_runtime: int) -> dict[str, Any] | None:
    link = gt_address(symbols, name)
    if link is None:
        return None
    bound = next_symbol_after(sorted_addrs, link)
    max_slots = min(MAX_SLOTS, (bound - link) // 8) if bound else MAX_SLOTS
    values = read_pointers(dump, anchor.phys(link), max_slots)
    length = table_length(values, text[0] + anchor.shift, text[1] + anchor.shift)
    values = values[:length]
    own_mode = most_common_value(values)
    slots = ni_slots(values, ni_runtime, length)
    return {"link_address": hex(link), "next_symbol_bound_slots": max_slots,
            "length": length, "own_mode_is_native_ni": own_mode == ni_runtime,
            "own_mode": hex(own_mode) if own_mode is not None else None,
            "ni_count": len(slots), "ni_slots": slots, "ni_compact": compact_ranges(slots),
            "_values": values}


def symbolize(value: int, shift: int, rev: Mapping[int, list[str]]) -> str:
    names = rev.get(value - shift)
    return "|".join(sorted(names)[:3]) if names else hex(value - shift)


def analyse_dump(path: Path, arch: str, gt_path: Path) -> dict[str, Any]:
    from pakunoda.core.memory_dump import MemoryDump

    gt = json.loads(gt_path.read_text())
    symbols = gt["symbols"]
    banner = base64.b64decode(symbols["linux_banner"]["constant_data"]).rstrip(b"\x00")
    text = text_range(symbols)
    sorted_addrs = sorted({a for a in (gt_address(symbols, n) for n in symbols) if a})
    ni_name, ni_link = first_address(symbols, NI_NAMES[arch])
    with MemoryDump(path) as dump:
        hits = find_banner_physicals(path, banner, dump)
        anchor, tried = locate_anchor(dump, hits, gt, arch)
        record: dict[str, Any] = {
            "dump": str(path), "gt_isf": str(gt_path), "arch": arch,
            "banner": banner.decode("latin-1").strip(),
            "version": parse_version(banner.decode("latin-1")),
            "banner_hits": len(hits), "anchor_attempts": tried[:8]}
        if anchor is None:
            record["error"] = "no banner hit yields a consistent sys_call_table"
            return record
        ni_runtime = ni_link + anchor.shift
        record.update({"kaslr_shift": hex(anchor.shift), "ni_symbol": ni_name,
                       "ni_link": hex(ni_link), "ni_runtime": hex(ni_runtime),
                       "ni_aliases": sorted(n for n in NI_NAMES[arch] + ("__ia32_sys_ni_syscall",)
                                            if gt_address(symbols, n) == ni_link)})
        rev = reverse_symbols(symbols, text[0], text[1])
        tables = {name: describe_table(dump, anchor, symbols, name, text, sorted_addrs, ni_runtime)
                  for name in ("sys_call_table",) + DECOY_TABLES[arch]}
        native = tables["sys_call_table"]
        x32 = tables.get("x32_sys_call_table")
        assert native is not None  # required() already placed sys_call_table
        record["ni_value_is_mode"] = native["own_mode_is_native_ni"]
        stub = dump.read(anchor.phys(ni_link), STUB_BYTES)
        record["stub_hex"] = stub.hex()
        record["stub_disasm"] = disassemble(stub, arch, ni_runtime)
        if x32 is not None:
            record["x32_discriminator"] = {
                str(s): {"native": symbolize(native["_values"][s], anchor.shift, rev),
                         "x32": symbolize(x32["_values"][s], anchor.shift, rev)}
                for s in X32_DISCRIMINATOR_SLOTS if s < min(native["length"], x32["length"])}
        record["tables"] = tables
    return record


# --------------------------------------------------------------------------
# aggregation + CLI
# --------------------------------------------------------------------------
THRESHOLDS = ((5, 1), (5, 10), (6, 1), (6, 8))


def aggregate(records: Sequence[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for arch in ("x86_64", "aarch64"):
        native = [{"version": r["version"], "length": r["tables"]["sys_call_table"]["length"],
                   "ni_slots": r["tables"]["sys_call_table"]["ni_slots"], "dump": r["dump"]}
                  for r in records if r["arch"] == arch and "tables" in r]
        if not native:
            continue
        native.sort(key=lambda r: tuple(r["version"]))
        summary = summarize_arch(native)
        pinned = summary["always_ni_below_min_length"]
        decoys: dict[str, Any] = {}
        for r in records:
            if r["arch"] != arch or "tables" not in r:
                continue
            ni_runtime = int(r["ni_runtime"], 16)
            for name, table in r["tables"].items():
                if table is None:
                    continue
                decoys.setdefault(name, {})[version_label(r["version"])] = {
                    **hit_rate(table["_values"], ni_runtime, pinned),
                    "length": table["length"]}
        out[arch] = {"all": summary, "buckets": bucket_summaries(native, THRESHOLDS),
                     "pinned": pinned, "pinned_compact": compact_ranges(pinned),
                     "pinned_hit_rates": decoys}
    return out


# --------------------------------------------------------------------------
# compat tables: their own pinned rows, discriminators and cross-hit matrix
# --------------------------------------------------------------------------
#: Tables numbered alike share a family: a slot one of them reassigns is
#: unsafe to pin in all of them, and the family's shortest measured table
#: bounds where future numbers land. x32 reuses the x86_64 numbers; ia32 and
#: the arm32 compat ABI each have their own.
NUMBERING_FAMILY = {"x86_64": {"sys_call_table": "x86_64", "x32_sys_call_table": "x86_64",
                               "ia32_sys_call_table": "i386"},
                    "aarch64": {"sys_call_table": "generic", "compat_sys_call_table": "arm"}}


def table_records(records: Sequence[Mapping[str, Any]], arch: str,
                  name: str) -> list[dict[str, Any]]:
    """``{version, length, ni_slots, values, ni}`` of *name* in every *arch* dump holding it."""
    out = []
    for r in records:
        table = (r.get("tables") or {}).get(name) if r.get("arch") == arch else None
        if table is not None:
            out.append({"version": tuple(r["version"]), "length": table["length"],
                        "ni_slots": table["ni_slots"], "values": table.get("_values", []),
                        "ni": int(r["ni_runtime"], 16), "dump": r["dump"]})
    return sorted(out, key=lambda t: t["version"])


def reassigned_slots(tables: Sequence[Mapping[str, Any]]) -> set[int]:
    """Slots ni at one version and a real handler at a *later* one (e.g. x86_64 335).

    A retirement (handler then ni) is a new generation; a reassignment is a
    slot no row may pin, since a newer kernel fills it.
    """
    ordered = sorted(tables, key=lambda t: t["version"])
    out: set[int] = set()
    for i, older in enumerate(ordered):
        for newer in ordered[i + 1:]:
            if newer["version"] > older["version"]:
                newer_ni = set(newer["ni_slots"])
                out |= {s for s in older["ni_slots"]
                        if s < newer["length"] and s not in newer_ni}
    return out


def derive_generations(own: Sequence[Mapping[str, Any]], bound: int,
                       unsafe: set[int]) -> list[dict[str, Any]]:
    """Cumulative pinned generations: ni in every record at or above each version.

    Only slots below *bound* (the family's shortest table) and outside
    *unsafe* (reassigned slots) are pinned.
    """
    generations: list[dict[str, Any]] = []
    cumulative: set[int] = set()
    own_sets = [(tuple(t["version"][:2]), set(t["ni_slots"])) for t in own]
    for version in sorted({v for v, _ in own_sets}):
        later = [slots for v, slots in own_sets if v >= version]
        pinned = {s for s in set.intersection(*later) if s < bound} - unsafe
        added = pinned - cumulative
        if added:
            generations.append({"since": list(version), "slots": compact_ranges(added),
                                "count": len(added)})
            cumulative |= added
    return generations


def must_not_hold(own: Sequence[Mapping[str, Any]],
                  others: Mapping[str, Sequence[Mapping[str, Any]]]) -> dict[str, list[int]]:
    """Per sibling table: slots *own* always assigns but the sibling always leaves ni.

    The generalisation of the x32 discriminator: where two tables share one
    stub, such a slot holding N rules the candidate out as *own*.
    """
    length = min(t["length"] for t in own)
    own_ni = set().union(*(set(t["ni_slots"]) for t in own))
    out: dict[str, list[int]] = {}
    for name, tables in others.items():
        if tables:
            always = set.intersection(*(set(t["ni_slots"]) for t in tables))
            out[name] = sorted(s for s in always if s < length and s not in own_ni)
    return out


def parse_generations(generations: Sequence[Mapping[str, Any]]) -> list[PinnedSlots]:
    """The shipped `PinnedSlots` per generation, the compact slot spec parsed once."""
    return [PinnedSlots(tuple(g["since"]), slot_set(g["slots"])) for g in generations]


def slots_at(generations: Sequence[PinnedSlots], version: tuple[int, ...]) -> set[int]:
    """The cumulative pinned set at *version* (empty below the floor).

    `NeverAssignedSignature.pinned_at`'s rule, looped here because that row
    refuses an empty generation list, which `derive_generations` may return.
    """
    release = tuple(version[:2])
    return set().union(*(g.slots for g in generations if release >= g.since))


def score_candidate(table: Mapping[str, Any], pinned: set[int],
                    forbidden: set[int]) -> dict[str, Any]:
    """How *table* fares against one row: pinned hits, length test, forbidden hits."""
    values, ni = table["values"], table["ni"]
    # hit_rate's own rate divides by in-range slots; this row divides by all.
    hits = hit_rate(values, ni, pinned)["hits"]
    bad = hit_rate(values, ni, forbidden)["hits"]
    length_ok = bool(pinned) and table["length"] > max(pinned)
    return {"pinned": len(pinned), "hits": hits,
            "rate": round(hits / len(pinned), 4) if pinned else None,
            "length": table["length"], "length_ok": length_ok, "forbidden_hits": bad,
            "accepted": bool(pinned) and hits == len(pinned) and length_ok and bad == 0}


def aggregate_compat(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Rows, discriminators and the full cross-hit matrix for every non-native table."""
    # Every table of every arch: the validator is arch-agnostic, so an x86_64
    # row also scores arm64's tables (and vice versa) on a real run.
    everywhere = {f"{arch}:{name}": table_records(records, arch, name)
                  for arch, families in NUMBERING_FAMILY.items() for name in families}
    out: dict[str, Any] = {}
    for arch, families in NUMBERING_FAMILY.items():
        tables = {name: everywhere[f"{arch}:{name}"] for name in families}
        for name, own in tables.items():
            if name != "sys_call_table" and own:
                out[name] = compat_row(arch, name, tables, everywhere)
    return out


def compat_row(arch: str, name: str, tables: Mapping[str, Sequence[Mapping[str, Any]]],
               everywhere: Mapping[str, Sequence[Mapping[str, Any]]]) -> dict[str, Any]:
    """Pinned generations, sibling discriminators and cross hits of table *name*."""
    own, families = tables[name], NUMBERING_FAMILY[arch]
    family = [ts for n, ts in tables.items() if families[n] == families[name]]
    bound = min(t["length"] for ts in family for t in ts)
    # Per table, then unioned: x32 leaving 13 ni while native fills it
    # is two tables differing, not a reassignment.
    unsafe = set().union(*(reassigned_slots(ts) for ts in family))
    generations = derive_generations(own, bound, unsafe)
    forbidden_by = must_not_hold(own, {n: ts for n, ts in tables.items() if n != name})
    forbidden = set().union(*map(set, forbidden_by.values()))
    return {"arch": arch, "versions": [version_label(t["version"]) for t in own],
            "lengths": [t["length"] for t in own], "family_bound": bound,
            "reassigned_in_family": sorted(unsafe),
            "generations": generations, "must_not_hold": forbidden_by,
            "must_not_hold_union": compact_ranges(forbidden),
            "cross_hits": cross_hits(everywhere, generations, forbidden)}


def cross_hits(everywhere: Mapping[str, Sequence[Mapping[str, Any]]],
               generations: Sequence[Mapping[str, Any]],
               forbidden: set[int]) -> dict[str, Any]:
    """``score_candidate`` of one row against every table of every arch."""
    parsed = parse_generations(generations)
    return {f"{n}@{version_label(t['version'])}": score_candidate(
        t, slots_at(parsed, t["version"]), forbidden)
        for n, ts in everywhere.items() for t in ts}


def strip_private(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: strip_private(v) for k, v in obj.items() if not k.startswith("_")}
    if isinstance(obj, list):
        return [strip_private(v) for v in obj]
    return obj


def resolve_specs(stems: Sequence[str] | None, root: Path) -> list[tuple[Path, str, Path]]:
    specs = []
    for name, arch, gt in DEFAULT_DUMPS:
        path = root / name
        stem = path.name.rsplit(".", 1)[0]
        if stems and stem not in stems and name not in stems:
            continue
        specs.append((path, arch, root / (gt or f"{stem}.gt.isf.json")))
    return specs


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--stems", nargs="*")
    parser.add_argument("--dump-root", type=Path, default=ACQUIRED)
    args = parser.parse_args(argv)
    records: list[dict[str, Any]] = []
    for path, arch, gt in resolve_specs(args.stems, args.dump_root):
        started = time.monotonic()
        try:
            record = analyse_dump(path, arch, gt)
        except Exception as exc:  # noqa: BLE001 -- a failed dump is reported, not fatal
            record = {"dump": str(path), "arch": arch, "error": f"{type(exc).__name__}: {exc}"}
        record["seconds"] = round(time.monotonic() - started, 1)
        print(f"{path.name}: {record.get('error') or 'ok'} ({record['seconds']}s)", flush=True)
        records.append(record)
    report = {"method": "banner-anchored physical contiguity; see module docstring",
              "dumps": records, "per_arch": aggregate(records),
              "compat": aggregate_compat(records)}
    args.out.write_text(json.dumps(strip_private(report), indent=1, default=list))
    return 0


if __name__ == "__main__":
    sys.exit(main())
