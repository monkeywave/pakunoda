#!/usr/bin/env python3
"""Volatility 3 plugin parity under a simulated ``CONFIG_KALLSYMS_ALL=n``.

Question: on a kernel whose kallsyms carries no data symbols, do pakunoda's
non-kallsyms recoveries supply everything Volatility 3 needs for malfind,
proc.Maps, pslist, lsmod, check_afinfo, kmsg, mountinfo and boottime?

Most real ``KALLSYMS_ALL=n`` images in the corpus (the ablation builds) use
5-level paging, which Volatility 3 2.28 cannot walk (0 rows). The one 4-level
exception is ``debian-12_6.1.0-28-arm64.lime``: a real ``KALLSYMS_ALL=n``
build, running 6.1.0-44-cloud-arm64 despite its file name, whose kallsyms
decodes 44,616 entries with a single 'D' and no d/b/B/r/R. On it the *full*
run below is already the real regime. For the 4-level ``KALLSYMS_ALL=y``
images the regime is simulated:

1. ``full.isf.json`` -- ``pakunoda extract --offline`` exactly as shipped.
2. A *blind* run of the pipeline, in a child process, in which the kallsyms
   scanner's table is cut down to what ``scripts/kallsyms.c`` keeps when
   ``all_symbols == 0``: text symbols only. Every recovery tier is forced
   (``force_recovery_tiers = all``) and ``verify_data_symbol_recovery`` is on.
   Any data symbol in this run's ISF therefore came from a non-kallsyms route.
3. ``stripped.isf.json`` -- the full ISF minus every symbol the kallsyms
   table typed as data, except those the blind run recovered, which carry the
   *recovered* address. Types, base types, enums and ``linux_banner``'s
   ``constant_data`` are untouched. ``stripped_nosysmap.isf.json`` further
   withholds names whose only route was a System.map in the page cache.
4. Volatility 3 on both ISFs (fresh symbol dir with a unique file name and a
   fresh ``--cache-path`` per run, see the identifier.cache staleness note),
   comparing normalised row sets per plugin.

Run: ``python3 experiments/kallsyms_all_n_plugin_parity.py --work-dir DIR``.
Stdlib only, apart from the pure ``pakunoda.scanners.kallsyms_regime``
constant ``TEXT_RANGES``; the pipeline is imported only inside the blind child.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from collections import Counter
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from _shared import ARM64_VOL3_PATH, X86_64_VOL3_PATH, vol3_location_args

from pakunoda.scanners.kallsyms_regime import TEXT_RANGES

REPO = Path(__file__).resolve().parents[1]
ACQUIRED = REPO / "experiments" / "dumps" / "acquired"
USER_CACHE = Path.home() / ".cache" / "pakunoda"
CACHE_LINKS = ("profile_manifest.json", "isf_profiles", "donor_index.json.gz")

VOL3 = {
    "x86_64": X86_64_VOL3_PATH,
    "aarch64": ARM64_VOL3_PATH,
}
#: Canonical plugin -> per-checkout name. The ARM64 fork (2.10) predates the
#: ``linux.malware.*`` move, so it carries the old names.
PLUGINS: dict[str, dict[str, str]] = {
    "malfind": {"x86_64": "linux.malware.malfind.Malfind", "aarch64": "linux.malfind.Malfind"},
    "proc.Maps": {"x86_64": "linux.proc.Maps", "aarch64": "linux.proc.Maps"},
    "pslist": {"x86_64": "linux.pslist.PsList", "aarch64": "linux.pslist.PsList"},
    "lsmod": {"x86_64": "linux.lsmod.Lsmod", "aarch64": "linux.lsmod.Lsmod"},
    "check_afinfo": {
        "x86_64": "linux.malware.check_afinfo.Check_afinfo",
        "aarch64": "linux.check_afinfo.Check_afinfo",
    },
    "kmsg": {"x86_64": "linux.kmsg.Kmsg", "aarch64": "linux.kmsg.Kmsg"},
    "mountinfo": {"x86_64": "linux.mountinfo.MountInfo", "aarch64": "linux.mountinfo.MountInfo"},
    # The ARM64 fork (2.10) has no linux.boottime, so it runs on x86_64 only.
    "boottime": {"x86_64": "linux.boottime.Boottime"},
}


def plugins_for(arch: str) -> list[str]:
    """Canonical plugin names the *arch* checkout provides."""
    return [plugin for plugin, names in PLUGINS.items() if arch in names]
DUMPS: tuple[tuple[str, str], ...] = (
    ("ubuntu-24.04_6.8.0-52-generic.lime", "x86_64"),
    ("fedora-41_6.11.4-301.fc41.x86_64.lime", "x86_64"),
    ("debian-12_6.1.0-28-arm64.lime", "aarch64"),
)

#: nm letters ``KALLSYMS_ALL=n`` drops: data, bss, rodata, weak objects.
DATA_TYPES = frozenset("dDbBrRvV")
#: nm letters it keeps unconditionally.
TEXT_TYPES = frozenset("tT")
#: ``scripts/kallsyms.c`` ``text_ranges``: the only ranges kept without ALL.
TEXT_RANGE_BOUNDS = TEXT_RANGES
#: Metadata keys that hold the oracle or bookkeeping, not a recovery route.
#: Route-path fragments that mean "read out of a System.map in the page cache".
SYSTEM_MAP_ROUTES = ("system_map", "residue", "page-cache-map")
#: Always recovered from the dump's own banner scan, which writes no metadata
#: route; a forced page-cache tier that also answers it must not hide that.
BANNER_SCAN_NAMES = frozenset({"linux_banner"})
NON_ROUTE_KEYS = frozenset({
    "kallsyms_symbols_pre_merge", "completion_blinded_names", "symbol_refusals",
    "pre_merge_tier_supplied", "producer",
})
PAKUNODA_TIMEOUT_S = 3600
VOL3_TIMEOUT_S = 3600


# --------------------------------------------------------------------------
# pure: the KALLSYMS_ALL=n model and the stripping
# --------------------------------------------------------------------------
def text_ranges(symbols: Mapping[str, int]) -> list[tuple[int, int]]:
    """The ``[start, end]`` text ranges *symbols* itself defines."""
    return [
        (symbols[lo], symbols[hi])
        for lo, hi in TEXT_RANGE_BOUNDS
        if lo in symbols and hi in symbols and symbols[lo] <= symbols[hi]
    ]


def survives_kallsyms_all_n(type_char: str, address: int,
                            ranges: Iterable[tuple[int, int]]) -> bool:
    """Whether a kallsyms entry is still emitted with ``KALLSYMS_ALL=n``.

    Text letters stay and data letters go; any other letter (weak, absolute,
    unknown) stays only inside a text range, as ``symbol_valid`` decides.
    """
    if type_char in TEXT_TYPES:
        return True
    if type_char in DATA_TYPES:
        return False
    return any(lo <= address <= hi for lo, hi in ranges)


def kallsyms_all_n_view(symbols: Mapping[str, int], types: Mapping[str, str],
                        ) -> dict[str, int]:
    """*symbols* cut down to what a ``KALLSYMS_ALL=n`` table would hold."""
    ranges = text_ranges(symbols)
    return {
        name: address for name, address in symbols.items()
        if survives_kallsyms_all_n(types.get(name, "?"), address, ranges)
    }


@dataclass
class StripResult:
    symbols: dict[str, dict[str, Any]]
    #: Names removed, with their kallsyms letter (None: not in kallsyms).
    dropped: dict[str, str | None] = field(default_factory=dict)
    #: Kallsyms-data names kept because the blind run recovered them.
    recovered: list[str] = field(default_factory=list)
    #: ``{name: {"recovered": hex, "full": hex, "kallsyms_type": t}}``.
    mismatches: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: Blind-run names the full ISF lacked, added with the blind address.
    added: list[str] = field(default_factory=list)


def strip_data_symbols(full_symbols: Mapping[str, Mapping[str, Any]],
                       kallsyms_types: Mapping[str, str],
                       recovered: Mapping[str, int],
                       blind_entries: Mapping[str, Mapping[str, Any]] | None = None,
                       ) -> StripResult:
    """The full ISF symbol table as a ``KALLSYMS_ALL=n`` run would leave it.

    A name kallsyms keeps without ALL stays as is. Any other name stays only
    if the blind run *recovered* it, and then at the recovered address; a
    difference from the full ISF is recorded as a mismatch. Everything else is
    dropped. *blind_entries* supplies the entry for recovered names the full
    ISF never had.
    """
    ranges = text_ranges({n: e["address"] for n, e in full_symbols.items()
                          if isinstance(e.get("address"), int)})
    out = StripResult(symbols={})
    for name, entry in full_symbols.items():
        type_char = kallsyms_types.get(name)
        address = entry.get("address", 0)
        if type_char is not None and survives_kallsyms_all_n(type_char, address, ranges):
            out.symbols[name] = dict(entry)
        elif name in recovered:
            out.symbols[name] = {**entry, "address": recovered[name]}
            if type_char is not None:
                out.recovered.append(name)
            if recovered[name] != address:
                out.mismatches[name] = {"recovered": hex(recovered[name]),
                                        "full": hex(address), "kallsyms_type": type_char}
        else:
            out.dropped[name] = type_char
    for name in sorted(set(recovered) - set(full_symbols)):
        base = dict((blind_entries or {}).get(name) or {})
        out.symbols[name] = {**base, "address": recovered[name]}
        out.added.append(name)
    out.recovered.sort()
    return out


def normalise_rows(rows: list[Any], plugin: str) -> list[str]:
    """Sorted, order-free canonical rows; malfind keyed on its region tuple."""
    flat: list[dict[str, Any]] = []

    def walk(items: list[Any]) -> None:
        for row in items:
            if isinstance(row, dict):
                flat.append({k: v for k, v in row.items() if k != "__children"})
                walk(row.get("__children") or [])

    walk(rows)
    if plugin == "malfind":
        flat = [{k: r.get(k) for k in ("PID", "Start", "End", "Protection")} for r in flat]
    return sorted(json.dumps(r, sort_keys=True, default=str) for r in flat)


def provenance_index(metadata: Mapping[str, Any]) -> dict[str, set[str]]:
    """``{name: {route path}}`` for every name *metadata* mentions.

    A route path is the top-level key, or ``key.subkey`` when the key holds a
    mapping of mappings (one entry per tier). One pass over the metadata,
    because the per-tier cross-check alone is megabytes on a large table.
    """
    index: dict[str, set[str]] = {}
    for key, value in metadata.items():
        if key in NON_ROUTE_KEYS:
            continue
        if isinstance(value, Mapping) and value and all(isinstance(v, Mapping)
                                                        for v in value.values()):
            for sub, inner in value.items():
                _collect(inner, f"{key}.{sub}", index)
        else:
            _collect(value, key, index)
    return index


def _collect(value: Any, path: str, index: dict[str, set[str]]) -> None:
    if isinstance(value, str):
        index.setdefault(value, set()).add(path)
    elif isinstance(value, Mapping):
        for k, v in value.items():
            if isinstance(k, str):
                index.setdefault(k, set()).add(path)
            _collect(v, path, index)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for v in value:
            _collect(v, path, index)


def only_via(routes: Mapping[str, set[str]], names: Iterable[str],
             family: Iterable[str]) -> set[str]:
    """Names whose every known route belongs to *family* (substring match)."""
    tokens = tuple(family)
    return {n for n in names
            if routes.get(n) and all(any(t in r for t in tokens) for r in routes[n])}


# --------------------------------------------------------------------------
# blind child: the pipeline with a KALLSYMS_ALL=n kallsyms table
# --------------------------------------------------------------------------
def blind_child(dump: Path, out_dir: Path) -> int:
    """Run the pipeline blind; write ISF, metadata and the pre-filter table."""
    from pakunoda.config import PakunodaConfig
    from pakunoda.forced_recovery import FORCE_RECOVERY_TIERS
    from pakunoda.pipeline import Pipeline
    from pakunoda.scanners.kallsyms_scanner import KallsymsScanner

    captured: dict[str, Any] = {}
    original = KallsymsScanner._scan

    def filtered_scan(self: Any, *args: Any, **kwargs: Any) -> Any:
        results = original(self, *args, **kwargs)
        for index, scan_result in enumerate(results):
            meta = scan_result.metadata
            symbols, types = meta.get("symbols") or {}, meta.get("symbol_types") or {}
            if index == 0 and "symbols" not in captured:
                captured.update(symbols=dict(symbols), types=dict(types))
            kept = kallsyms_all_n_view(symbols, types)
            meta["symbols"] = kept
            meta["symbol_types"] = {n: t for n, t in types.items() if n in kept}
            meta["num_symbols"] = len(kept)
        return results

    KallsymsScanner._scan = filtered_scan  # type: ignore[method-assign]
    config = PakunodaConfig(offline=True, verify_data_symbol_recovery=True,
                            force_recovery_tiers=frozenset(FORCE_RECOVERY_TIERS))
    started = time.monotonic()
    result = Pipeline().run(dump, config)
    seconds = time.monotonic() - started
    _write_json(out_dir / "blind.isf.json", result.isf_json or {})
    _write_json(out_dir / "kallsyms_full.json", captured)
    _write_json(out_dir / "blind_meta.json", {
        "seconds": seconds, "success": result.success, "warnings": result.warnings,
        "errors": result.errors, "metadata": result.metadata,
    })
    return 0 if result.isf_json else 2


def _write_json(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, default=_jsonable, sort_keys=True), encoding="utf-8")


def _jsonable(value: Any) -> Any:
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    if isinstance(value, bytes):
        return value.hex()
    return repr(value)


# --------------------------------------------------------------------------
# orchestration
# --------------------------------------------------------------------------
def fresh_cache_dir(root: Path) -> Path:
    """A PAKUNODA_CACHE_DIR holding only links to the shared profile caches."""
    cache = root / f"pakunoda_cache_{uuid.uuid4().hex[:8]}"
    cache.mkdir(parents=True)
    for name in CACHE_LINKS:
        if (USER_CACHE / name).exists():
            (cache / name).symlink_to(USER_CACHE / name)
    return cache


def run_logged(cmd: list[str], env: dict[str, str], timeout: int) -> dict[str, Any]:
    started = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env,
                              timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return {"exit": None, "timed_out": True, "seconds": timeout, "stdout": "", "stderr": ""}
    return {"exit": proc.returncode, "seconds": round(time.monotonic() - started, 1),
            "stdout": proc.stdout, "stderr": proc.stderr}


def pakunoda_runs(dump: Path, dump_dir: Path) -> dict[str, Any]:
    """The shipped CLI run and the blind run, each from its own fresh cache."""
    def env_for() -> dict[str, str]:
        return {**os.environ, "PAKUNODA_CACHE_DIR": str(fresh_cache_dir(dump_dir))}

    cli = shutil.which("pakunoda") or "pakunoda"
    full = [cli, "extract", str(dump), "--json", "--offline",
            "-o", str(dump_dir / "full.isf.json")]
    blind = [sys.executable, str(Path(__file__).resolve()), "--blind-child",
             str(dump), str(dump_dir)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        full_f = pool.submit(run_logged, full, env_for(), PAKUNODA_TIMEOUT_S)
        blind_f = pool.submit(run_logged, blind, env_for(), PAKUNODA_TIMEOUT_S)
        return {"full": _brief(full_f.result()), "blind": _brief(blind_f.result())}


def _brief(run: dict[str, Any]) -> dict[str, Any]:
    return {**{k: v for k, v in run.items() if k not in ("stdout", "stderr")},
            "stderr_tail": run.get("stderr", "")[-1500:]}


#: The ISF variants each plugin runs on. ``stripped_nosysmap`` also withholds
#: every name only a page-cache System.map supplied, which a host without one
#: on disk (or with it evicted) would not have.
VARIANTS = ("full", "stripped", "stripped_nosysmap")


def build_stripped(dump_dir: Path) -> dict[str, Any]:
    """Write both stripped ISFs; return the stripping report."""
    full = json.loads((dump_dir / "full.isf.json").read_text())
    blind_syms = json.loads((dump_dir / "blind.isf.json").read_text()).get("symbols") or {}
    types = json.loads((dump_dir / "kallsyms_full.json").read_text()).get("types") or {}
    routes = provenance_index(json.loads((dump_dir / "blind_meta.json").read_text())["metadata"])
    recovered = {n: e["address"] for n, e in blind_syms.items()
                 if isinstance(e.get("address"), int)}
    result = strip_data_symbols(full["symbols"], types, recovered, blind_syms)
    _write_json(dump_dir / "stripped.isf.json", {**full, "symbols": result.symbols})
    sysmap_only = only_via(routes, recovered, SYSTEM_MAP_ROUTES) - BANNER_SCAN_NAMES
    strict = strip_data_symbols(full["symbols"], types,
                                {n: a for n, a in recovered.items() if n not in sysmap_only},
                                blind_syms)
    _write_json(dump_dir / "stripped_nosysmap.isf.json", {**full, "symbols": strict.symbols})
    text_shift = sum(1 for n, e in full["symbols"].items()
                     if n in types and n not in result.recovered and n not in result.dropped
                     and n in blind_syms and blind_syms[n].get("address") != e.get("address"))
    non_text = [n for n in full["symbols"] if n not in result.dropped
                and not (n in types and n not in result.recovered)]
    return {
        "full_symbols": len(full["symbols"]), "stripped_symbols": len(result.symbols),
        "stripped_nosysmap_symbols": len(strict.symbols),
        "kallsyms_entries": len(types),
        "kallsyms_type_letters": dict(sorted(Counter(types.values()).items())),
        "kallsyms_data_in_full_isf": sum(1 for n in full["symbols"]
                                         if types.get(n) in DATA_TYPES),
        "route_counts": dict(Counter(
            "+".join(sorted({r.split(".")[-1] for r in routes.get(n, ())})) or "unattributed"
            for n in non_text).most_common()),
        "recovered_data": {n: sorted(routes.get(n, ())) for n in result.recovered},
        "unattributed_recovered": [n for n in result.recovered if not routes.get(n)],
        "dropped": result.dropped, "dropped_nosysmap": strict.dropped,
        "mismatches": result.mismatches, "added": result.added,
        "kept_text_address_differs_in_blind": text_shift,
    }


def container_args(dump: Path) -> list[str]:
    """Vol3 location flags for *dump* (see `_shared.vol3_location_args`)."""
    return vol3_location_args(dump)


def run_vol3(arch: str, plugin: str, isf: Path, dump: Path, scratch: Path) -> dict[str, Any]:
    """One plugin on one ISF from a fresh symbol dir and Vol3 cache."""
    tag = uuid.uuid4().hex[:12]
    symbols, cache = scratch / f"sym_{tag}", scratch / f"vcache_{tag}"
    (symbols / "linux").mkdir(parents=True)
    cache.mkdir()
    shutil.copyfile(isf, symbols / "linux" / f"{isf.stem}_{tag}.json")
    name = PLUGINS[plugin][arch]
    cmd = [sys.executable, str(VOL3[arch]), "-q", "-r", "json", "--offline",
           "--cache-path", str(cache), "-s", str(symbols), *container_args(dump), name]
    run = run_logged(cmd, dict(os.environ), VOL3_TIMEOUT_S)
    shutil.rmtree(symbols, ignore_errors=True)
    shutil.rmtree(cache, ignore_errors=True)
    try:
        rows = json.loads(run["stdout"])
    except json.JSONDecodeError:
        rows = None
    return {"plugin": name, "exit": run["exit"], "seconds": run["seconds"],
            "rows": normalise_rows(rows, plugin) if isinstance(rows, list) else None,
            "symbol_errors": _symbol_complaints(run["stderr"]),
            "stderr_tail": run["stderr"][-800:]}


def _symbol_complaints(stderr: str) -> list[str]:
    lines = [ln.strip() for ln in stderr.splitlines()
             if re.search(r"symbol|unsatisfied|requirement", ln, re.IGNORECASE)]
    return lines[:8]


def differing_columns(full_rows: list[str], other_rows: list[str]) -> list[str]:
    """Columns whose multiset of values differs between two normalised row sets."""
    def columns(rows: list[str]) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for row in rows:
            for key, value in json.loads(row).items():
                out.setdefault(key, []).append(json.dumps(value, default=str))
        return {k: sorted(v) for k, v in out.items()}

    a, b = columns(full_rows), columns(other_rows)
    return sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))


def compare(full: dict[str, Any], stripped: dict[str, Any]) -> dict[str, Any]:
    rf, rs = full["rows"], stripped["rows"]
    return {
        "rows_full": None if rf is None else len(rf),
        "rows_stripped": None if rs is None else len(rs),
        "identical": rf is not None and rf == rs,
        "differing_columns": differing_columns(rf or [], rs or []),
        "only_full": None if rf is None or rs is None else len(set(rf) - set(rs)),
        "only_stripped": None if rf is None or rs is None else len(set(rs) - set(rf)),
        "full_exit": full["exit"], "stripped_exit": stripped["exit"],
        "stripped_symbol_errors": stripped["symbol_errors"],
        "stripped_stderr_tail": "" if stripped["exit"] == 0 else stripped["stderr_tail"],
        "full_stderr_tail": "" if full["exit"] == 0 else full["stderr_tail"],
        "seconds": [full["seconds"], stripped["seconds"]],
    }


def vol3_literals(arch: str) -> set[str]:
    """Every quoted identifier in the checkout's framework: who *could* ask."""
    root = VOL3[arch].parent / "volatility3" / "framework"
    pattern = re.compile(r"[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']")
    found: set[str] = set()
    for path in root.rglob("*.py"):
        found.update(pattern.findall(path.read_text(errors="replace")))
    return found


def process_dump(name: str, arch: str, work: Path, workers: int) -> dict[str, Any]:
    dump = (ACQUIRED / name).resolve()
    dump_dir = work / Path(name).stem
    dump_dir.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    report: dict[str, Any] = {"dump": str(dump), "arch": arch,
                              "pakunoda": pakunoda_runs(dump, dump_dir)}
    if not all((dump_dir / f).is_file() for f in ("full.isf.json", "blind.isf.json")):
        report["error"] = "pakunoda produced no ISF"
        return report
    report["strip"] = build_stripped(dump_dir)
    literals = vol3_literals(arch)
    for key in ("dropped", "dropped_nosysmap"):
        report["strip"][f"{key}_named_in_vol3"] = sorted(
            n for n in report["strip"][key] if n in literals)
    plugins = plugins_for(arch)
    jobs = [(p, v) for p in plugins for v in VARIANTS]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {job: pool.submit(run_vol3, arch, job[0], dump_dir / f"{job[1]}.isf.json",
                                    dump, dump_dir) for job in jobs}
        runs = {job: f.result() for job, f in futures.items()}
    report["plugins"] = {
        p: {v: compare(runs[(p, "full")], runs[(p, v)]) for v in VARIANTS[1:]} for p in plugins}
    report["wall_seconds"] = round(time.monotonic() - started, 1)
    return report


def print_summary(reports: list[dict[str, Any]]) -> None:
    for rep in reports:
        print(f"\n== {Path(rep['dump']).name} ({rep['arch']}) wall {rep.get('wall_seconds')}s")
        if "error" in rep:
            print("  ERROR:", rep["error"], json.dumps(rep["pakunoda"])[:1500])
            continue
        s = rep["strip"]
        print(f"  kallsyms letters {s['kallsyms_type_letters']}")
        print(f"  symbols full {s['full_symbols']} -> stripped {s['stripped_symbols']} "
              f"-> nosysmap {s['stripped_nosysmap_symbols']}; recovered kallsyms-data "
              f"{len(s['recovered_data'])}, mismatches {len(s['mismatches'])}, "
              f"unattributed {s['unattributed_recovered']}")
        print(f"  routes of kept non-text names: {s['route_counts']}")
        for plugin, by_variant in rep["plugins"].items():
            for variant, c in by_variant.items():
                print(f"  {plugin:13s} {variant:18s} full={c['rows_full']} "
                      f"this={c['rows_stripped']} identical={c['identical']} "
                      f"cols={c['differing_columns']} exits={c['full_exit']}/{c['stripped_exit']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", type=Path)
    parser.add_argument("--only", help="substring of a dump name to run alone")
    parser.add_argument("--vol3-workers", type=int, default=4)
    parser.add_argument("--blind-child", nargs=2, metavar=("DUMP", "OUT_DIR"))
    args = parser.parse_args(argv)
    if args.blind_child:
        return blind_child(Path(args.blind_child[0]), Path(args.blind_child[1]))
    if args.work_dir is None:
        parser.error("--work-dir is required")
    args.work_dir.mkdir(parents=True, exist_ok=True)
    selected = [(n, a) for n, a in DUMPS if not args.only or args.only in n]
    with ThreadPoolExecutor(max_workers=len(selected) or 1) as pool:
        reports = list(pool.map(
            lambda d: process_dump(d[0], d[1], args.work_dir, args.vol3_workers), selected))
    _write_json(args.work_dir / "report.json", reports)
    print_summary(reports)
    return 0


if __name__ == "__main__":
    sys.exit(main())
