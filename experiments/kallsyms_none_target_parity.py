#!/usr/bin/env python3
"""Target-symbol parity under a simulated ``CONFIG_KALLSYMS=n``.

Question: with no kallsyms table at all, which of the four symbols the
``KALLSYMS=n`` gaps (R216/R217/R218) are about -- ``modules``,
``mount_hashtable``, ``mountpoint_hashtable`` and ``sys_call_table`` -- does
Pakunoda still publish, and is every published address right?

Per dump, two child processes run ``Pipeline().run(dump, PakunodaConfig(
offline=True, kallsyms_regime=r))`` for ``r`` in ``full`` and ``none``. Both
are production mode: ``verify_data_symbol_recovery`` keeps its default
(False) and no recovery tier is forced. Each child gets its own fresh
``PAKUNODA_CACHE_DIR`` holding read-only symlinks to the donor inputs
(`nonregression_guard.make_shadow_cache`), so neither arm can see what the
other wrote.

Oracle, in order: a ``--system-map STEM=PATH`` override (link-frame
``System.map``), a ``--gt-isf STEM=PATH`` override, ``<stem>.gt.isf.json``
beside the dump, else the ``full`` arm. All are link-frame, as is every address
Pakunoda emits, so addresses compare directly.

Verdicts, per symbol: ``match``, ``abstain`` (the none arm published nothing),
``WRONG``, ``frame_mismatch`` (``init_task`` or ``linux_banner`` differs between
the arms, or ``init_task`` between the oracle and the full arm -- an address
comparison across frames proves nothing), ``artefact`` (the none arm adopted it
from a page-cache System.map, its residue, or a donor-selected profile) and
``no_oracle`` (the oracle itself has no address for it).

Outputs: ``W/<stem>/{full,none}.isf.json``, ``W/<stem>/{full,none}.result.json``
(the child's warnings, errors, timings and metadata), ``W/<stem>/meta.json``,
``W/rows.json`` and ``W/summary.csv``. Exit 1 on any ``WRONG``.

Run::

    python3 experiments/kallsyms_none_target_parity.py --work-dir W [--dry-run]
        [--stems STEM ...] [--symbols NAME ...] [--timeout S] [--dump-root DIR]
        [--system-map STEM=PATH ...] [--gt-isf STEM=PATH ...]
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kallsyms_all_n_plugin_parity import provenance_index, run_logged
from nonregression_guard import DEFAULT_DONOR_CACHE, dump_stem, make_shadow_cache
from system_map import load_system_map

REPO = Path(__file__).resolve().parents[1]
ACQUIRED = REPO / "experiments" / "dumps" / "acquired"
NOKALLSYMS_SYSTEM_MAP = (REPO / "experiments" / "dumps" / "kernels" / "nokallsyms"
                         / "System.map-nokallsyms")

ARMS = ("full", "none")
DEFAULT_SYMBOLS = ("modules", "mount_hashtable", "mountpoint_hashtable", "sys_call_table")
FRAME_SYMBOLS = ("init_task", "linux_banner")
DEFAULT_TIMEOUT_S = 3600

MATCH, ABSTAIN, WRONG = "match", "abstain", "WRONG"
FRAME_MISMATCH, ARTEFACT, NO_ORACLE = "frame_mismatch", "artefact", "no_oracle"

#: ``PipelineResult.metadata`` keys whose ``symbols`` list names adopted from a
#: page-cache System.map (`pipeline.SYSTEM_MAP_ADOPTED_KEY`,
#: `pipeline.SYSTEM_MAP_RESIDUE_KEY`). Spelled here rather than imported so the
#: parent process never imports the pipeline.
ARTEFACT_METADATA_KEYS = ("system_map_adopted", "system_map_residue_provenance")
#: ISF ``metadata.producer.pakunoda`` key present when the whole profile was
#: selected from a donor (`pipeline.DONOR_PROVENANCE_KEY`).
DONOR_PROFILE_KEY = "donor_profile"
DONOR_ROUTE = "donor_profile"
#: Suffix of a per-symbol outcome record whose key, not content, names the
#: symbol (`pipeline.MODULES_SYMBOL_KEY` is ``modules_symbol``).
PER_SYMBOL_KEY_SUFFIX = "_symbol"


@dataclass(frozen=True)
class DumpSpec:
    """One dump and, optionally, a fixed oracle file for it."""

    path: Path
    gt_isf: Path | None = None
    system_map: Path | None = None

    @property
    def stem(self) -> str:
        return dump_stem(self.path)


#: The T0 set (all 4-level paging) plus the real nokallsyms build. File names
#: are relative to ``--dump-root``. The ubuntu-24.04 arm64 dump carries a
#: ``_lime`` suffix its GT file does not, so its GT is named explicitly.
DEFAULT_DUMPS: tuple[tuple[str, str | None, Path | None], ...] = (
    ("ubuntu-20.04_5.4.0-216-generic.lime", None, None),
    ("debian-11_5.10.0-36-amd64.lime", None, None),
    ("ubuntu-24.04_6.8.0-52-generic.lime", None, None),
    ("fedora-41_6.11.4-301.fc41.x86_64.lime", None, None),
    ("ubuntu-22.04_5.15.0-131-generic.lime", None, None),
    ("debian-12_6.1.0-28-arm64.lime", None, None),
    ("fedora-40_6.8.5-301.fc40.aarch64.lime", None, None),
    ("ubuntu-24.04-arm64_6.8.0-106-generic_lime.lime",
     "ubuntu-24.04-arm64_6.8.0-106-generic.gt.isf.json", None),
    ("sonic-master_6.1.0-29-2-arm64.elf", None, None),
    ("ubuntu-22.04_6.1.128-pakunoda-nokallsyms.lime", None, NOKALLSYMS_SYSTEM_MAP),
)


# --------------------------------------------------------------------------
# pure: oracle, frame check, provenance, verdicts, rows
# --------------------------------------------------------------------------
def isf_addresses(isf: Mapping[str, Any] | None, names: Iterable[str]) -> dict[str, int | None]:
    """``{name: address}`` from an ISF; None when absent or zero.

    Zero is dropped because dwarf2json writes unplaced declarations at 0, and
    scoring against one would call every correct recovery wrong.
    """
    symbols = (isf or {}).get("symbols") or {}
    out: dict[str, int | None] = {}
    for name in names:
        entry = symbols.get(name)
        address = entry.get("address") if isinstance(entry, Mapping) else None
        out[name] = address if isinstance(address, int) and address else None
    return out


def system_map_addresses(path: Path, names: Iterable[str]) -> dict[str, int | None]:
    """``{name: address}`` from a link-frame ``System.map``; lowest duplicate wins."""
    symbols = load_system_map(path).symbols
    return {name: (symbols.get(name) or {}).get("address") or None for name in names}


def resolve_oracle_source(spec: DumpSpec) -> tuple[str, Path | None]:
    """``(kind, path)``: ``system_map``, ``gt_isf`` or ``full_arm`` (no path)."""
    if spec.system_map is not None:
        return "system_map", spec.system_map
    candidates = [spec.gt_isf] if spec.gt_isf else []
    candidates.append(spec.path.parent / f"{spec.stem}.gt.isf.json")
    for candidate in candidates:
        if candidate is not None and candidate.is_file():
            return "gt_isf", candidate
    return "full_arm", None


def oracle_addresses(kind: str, path: Path | None, names: Iterable[str],
                     full_isf: Mapping[str, Any] | None) -> dict[str, int | None]:
    """The oracle's ``{name: address}`` for *names*."""
    if kind == "system_map" and path is not None:
        return system_map_addresses(path, names)
    if kind == "gt_isf" and path is not None:
        return isf_addresses(json.loads(path.read_text(encoding="utf-8")), names)
    return isf_addresses(full_isf, names)


def _differs(a: int | None, b: int | None) -> bool:
    return a is not None and b is not None and a != b


def frame_check(full: Mapping[str, int | None], none: Mapping[str, int | None],
                oracle: Mapping[str, int | None]) -> dict[str, Any]:
    """Whether the two arms (and the oracle) share one frame.

    ``mismatch`` when any `FRAME_SYMBOLS` entry differs between the arms, or
    ``init_task`` differs between the oracle and the full arm. A side that
    lacks the symbol cannot disagree, so it never forces a mismatch.
    """
    reasons = [f"{n}: full {_hex(full.get(n))} != none {_hex(none.get(n))}"
               for n in FRAME_SYMBOLS if _differs(full.get(n), none.get(n))]
    if _differs(oracle.get("init_task"), full.get("init_task")):
        reasons.append(f"init_task: oracle {_hex(oracle.get('init_task'))} "
                       f"!= full {_hex(full.get('init_task'))}")
    return {"status": "mismatch" if reasons else "ok", "reasons": reasons}


def artefact_names(metadata: Mapping[str, Any], isf: Mapping[str, Any] | None) -> dict[str, str]:
    """``{name: route}`` for names the run took from a System.map or a donor."""
    out: dict[str, str] = {}
    for key in ARTEFACT_METADATA_KEYS:
        record = metadata.get(key)
        names = record.get("symbols") if isinstance(record, Mapping) else None
        for name in names or ():
            out.setdefault(name, key)
    if is_donor_profile(isf):
        for name in ((isf or {}).get("symbols") or {}):
            out.setdefault(name, DONOR_ROUTE)
    return out


def is_donor_profile(isf: Mapping[str, Any] | None) -> bool:
    """True when the ISF records that its profile was selected from a donor."""
    producer = ((isf or {}).get("metadata") or {}).get("producer") or {}
    pakunoda = producer.get("pakunoda") if isinstance(producer, Mapping) else None
    return isinstance(pakunoda, Mapping) and DONOR_PROFILE_KEY in pakunoda


def classify(oracle: int | None, none: int | None, *, frame_ok: bool,
             artefact: bool) -> str:
    """One symbol's verdict; see the module docstring for the order."""
    if not frame_ok:
        return FRAME_MISMATCH
    if none is None:
        return ABSTAIN
    if artefact:
        return ARTEFACT
    if oracle is None:
        return NO_ORACLE
    return MATCH if none == oracle else WRONG


def _hex(value: int | None) -> str | None:
    return None if value is None else hex(value)


def symbol_row(name: str, *, oracle: Mapping[str, int | None], full: Mapping[str, int | None],
               none: Mapping[str, int | None], frame_ok: bool,
               provenance: Mapping[str, Any]) -> dict[str, Any]:
    """One rows.json entry for *name*."""
    route = provenance.get("artefacts", {}).get(name)
    verdict = classify(oracle.get(name), none.get(name), frame_ok=frame_ok,
                       artefact=route is not None)
    return {
        "oracle": _hex(oracle.get(name)), "full": _hex(full.get(name)),
        "none": _hex(none.get(name)), "verdict": verdict,
        "provenance": {"artefact_route": route,
                       "routes": sorted(provenance.get("routes", {}).get(name, ()))},
    }


def dump_rows(symbols: Sequence[str], oracle: Mapping[str, int | None],
              full: Mapping[str, int | None], none: Mapping[str, int | None],
              provenance: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """``(rows, frame)`` for one dump: every target plus the frame symbols."""
    frame = frame_check(full, none, oracle)
    frame_ok = frame["status"] == "ok"
    rows = {name: symbol_row(name, oracle=oracle, full=full, none=none,
                             frame_ok=frame_ok, provenance=provenance)
            for name in (*symbols, *(n for n in FRAME_SYMBOLS if n not in symbols))}
    return rows, frame


def none_provenance(metadata: Mapping[str, Any], isf: Mapping[str, Any] | None,
                    names: Iterable[str]) -> dict[str, Any]:
    """The none arm's artefact routes and every metadata route naming *names*."""
    wanted = set(names)
    routes = {n: set(r) for n, r in provenance_index(metadata).items() if n in wanted}
    for name in wanted:
        if isinstance(metadata.get(f"{name}{PER_SYMBOL_KEY_SUFFIX}"), Mapping):
            routes.setdefault(name, set()).add(f"{name}{PER_SYMBOL_KEY_SUFFIX}")
    return {"artefacts": artefact_names(metadata, isf), "routes": routes}


SUMMARY_FIELDS = ("stem", "symbol", "oracle_source", "oracle", "full", "none",
                  "verdict", "artefact_route")


def summary_lines(rows: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Flatten rows.json into one CSV record per (stem, symbol)."""
    lines = []
    for stem, entry in rows.items():
        for symbol, row in entry["symbols"].items():
            lines.append({"stem": stem, "symbol": symbol,
                          "oracle_source": entry["oracle_source"],
                          **{k: row[k] for k in ("oracle", "full", "none", "verdict")},
                          "artefact_route": row["provenance"]["artefact_route"]})
    return lines


def any_wrong(rows: Mapping[str, Mapping[str, Any]]) -> bool:
    """True when any symbol of any dump is ``WRONG``."""
    return any(row["verdict"] == WRONG
               for entry in rows.values() for row in entry["symbols"].values())


def parse_overrides(pairs: Iterable[str]) -> dict[str, Path]:
    """``STEM=PATH`` pairs to ``{stem: path}``; raises ValueError on a bad pair."""
    out: dict[str, Path] = {}
    for pair in pairs:
        stem, sep, path = pair.partition("=")
        if not sep or not stem or not path:
            raise ValueError(f"expected STEM=PATH, got {pair!r}")
        out[stem] = Path(os.path.expanduser(path))
    return out


def default_specs(dump_root: Path) -> list[DumpSpec]:
    """The T0 set, resolved against *dump_root*."""
    return [DumpSpec(dump_root / name, dump_root / gt if gt else None, smap)
            for name, gt, smap in DEFAULT_DUMPS]


def select_specs(specs: Sequence[DumpSpec], stems: Sequence[str] | None,
                 gt_isf: Mapping[str, Path], system_map: Mapping[str, Path]) -> list[DumpSpec]:
    """Defaults filtered to *stems* (stem or dump path), with overrides applied."""
    by_stem = {s.stem: s for s in specs}
    chosen = []
    for token in stems or by_stem:
        spec = by_stem.get(token) or DumpSpec(Path(os.path.expanduser(token)))
        chosen.append(DumpSpec(spec.path, gt_isf.get(spec.stem, spec.gt_isf),
                               system_map.get(spec.stem, spec.system_map)))
    return chosen


def work_dir_problem(path: Path) -> str | None:
    """Why *path* cannot be the work dir (it must be new or empty), or None."""
    if not path.exists():
        return None
    if not path.is_dir():
        return f"{path} exists and is not a directory"
    if any(path.iterdir()):
        return f"{path} is not empty"
    return None


# --------------------------------------------------------------------------
# child: one pipeline run in one regime
# --------------------------------------------------------------------------
def child(dump: Path, regime: str, out_dir: Path) -> int:
    """Run the pipeline under *regime*; write ``<regime>.isf.json`` and ``.result.json``."""
    import pakunoda
    from pakunoda.config import PakunodaConfig
    from pakunoda.pipeline import Pipeline

    config = PakunodaConfig(offline=True, kallsyms_regime=regime)  # type: ignore[arg-type]
    started = time.monotonic()
    result = Pipeline().run(dump, config)
    _write_json(out_dir / f"{regime}.isf.json", result.isf_json or {})
    _write_json(out_dir / f"{regime}.result.json", {
        "seconds": round(time.monotonic() - started, 1), "success": result.success,
        "warnings": result.warnings, "errors": result.errors, "timings": result.timings,
        "metadata": result.metadata, "pakunoda_file": pakunoda.__file__,
        "verify_data_symbol_recovery": config.verify_data_symbol_recovery,
    })
    return 0 if result.isf_json else 2


def _write_json(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, default=_jsonable, sort_keys=True, indent=1),
                    encoding="utf-8")


def _jsonable(value: Any) -> Any:
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    if isinstance(value, bytes):
        return value.hex()
    return repr(value)


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


# --------------------------------------------------------------------------
# orchestration
# --------------------------------------------------------------------------
def child_env(cache_dir: Path) -> dict[str, str]:
    """Environment for a child: its own cache dir, this tree's ``src`` first."""
    pythonpath = os.pathsep.join(p for p in (str(REPO / "src"), os.environ.get("PYTHONPATH")) if p)
    return {**os.environ, "PAKUNODA_CACHE_DIR": str(cache_dir), "PYTHONPATH": pythonpath}


def run_arm(spec: DumpSpec, regime: str, dump_dir: Path, timeout: int) -> dict[str, Any]:
    """One child process for *regime*; returns its exit record (no output text)."""
    cache = dump_dir / f"cache_{regime}"
    linked = make_shadow_cache(cache, DEFAULT_DONOR_CACHE)
    cmd = [sys.executable, str(Path(__file__).resolve()), "--child",
           str(spec.path), regime, str(dump_dir)]
    run = run_logged(cmd, child_env(cache), timeout)
    result = _read_json(dump_dir / f"{regime}.result.json")
    return {"exit": run["exit"], "timed_out": run.get("timed_out", False),
            "seconds": run["seconds"], "linked_cache": linked,
            "warnings": result.get("warnings", []), "errors": result.get("errors", []),
            "timings": result.get("timings", {}), "stderr_tail": run["stderr"][-1500:]}


def evaluate_dump(spec: DumpSpec, dump_dir: Path, symbols: Sequence[str]) -> dict[str, Any]:
    """Load both arms and the oracle; build this dump's rows.json entry."""
    names = (*symbols, *FRAME_SYMBOLS)
    isfs = {arm: _read_json(dump_dir / f"{arm}.isf.json") for arm in ARMS}
    kind, path = resolve_oracle_source(spec)
    oracle = oracle_addresses(kind, path, names, isfs["full"])
    metadata = _read_json(dump_dir / "none.result.json").get("metadata", {})
    provenance = none_provenance(metadata, isfs["none"], names)
    rows, frame = dump_rows(symbols, oracle, isf_addresses(isfs["full"], names),
                            isf_addresses(isfs["none"], names), provenance)
    return {"dump": str(spec.path), "oracle_source": kind,
            "oracle_path": str(path) if path else None, "frame": frame, "symbols": rows}


def process_dump(spec: DumpSpec, work: Path, symbols: Sequence[str],
                 timeout: int) -> dict[str, Any]:
    """Run both arms of one dump in parallel, write its meta.json, score it."""
    dump_dir = work / spec.stem
    dump_dir.mkdir(parents=True)
    with ThreadPoolExecutor(max_workers=len(ARMS)) as pool:
        futures = {arm: pool.submit(run_arm, spec, arm, dump_dir, timeout) for arm in ARMS}
        meta = {arm: f.result() for arm, f in futures.items()}
    _write_json(dump_dir / "meta.json", meta)
    return evaluate_dump(spec, dump_dir, symbols)


def write_outputs(work: Path, rows: Mapping[str, Any]) -> None:
    _write_json(work / "rows.json", rows)
    with (work / "summary.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=SUMMARY_FIELDS)
        writer.writeheader()
        writer.writerows(summary_lines(rows))


def print_plan(specs: Sequence[DumpSpec]) -> int:
    """Dry run: each dump, whether it exists, and its oracle. Exit 1 if any is missing."""
    missing = 0
    for spec in specs:
        kind, path = resolve_oracle_source(spec)
        exists = spec.path.is_file()
        missing += not exists
        print(f"{'OK  ' if exists else 'MISS'} {spec.stem}\n     dump   {spec.path}\n"
              f"     oracle {kind}{f' {path}' if path else ''}")
    return 1 if missing else 0


def print_summary(rows: Mapping[str, Mapping[str, Any]]) -> None:
    for stem, entry in rows.items():
        print(f"\n== {stem}  oracle={entry['oracle_source']}  frame={entry['frame']['status']}")
        for reason in entry["frame"]["reasons"]:
            print(f"   frame: {reason}")
        for symbol, row in entry["symbols"].items():
            print(f"   {symbol:22s} {row['verdict']:15s} oracle={row['oracle']} "
                  f"full={row['full']} none={row['none']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work-dir", type=Path)
    parser.add_argument("--stems", nargs="+", help="default-set stems or dump paths")
    parser.add_argument("--symbols", nargs="+", default=list(DEFAULT_SYMBOLS))
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_S)
    parser.add_argument("--dump-root", type=Path, default=ACQUIRED)
    parser.add_argument("--system-map", action="append", default=[], metavar="STEM=PATH")
    parser.add_argument("--gt-isf", action="append", default=[], metavar="STEM=PATH")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--child", nargs=3, metavar=("DUMP", "REGIME", "OUT_DIR"),
                        help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.child:
        return child(Path(args.child[0]), args.child[1], Path(args.child[2]))
    try:
        specs = select_specs(default_specs(args.dump_root), args.stems,
                             parse_overrides(args.gt_isf), parse_overrides(args.system_map))
    except ValueError as exc:
        parser.error(str(exc))
    if args.dry_run:
        return print_plan(specs)
    if args.work_dir is None:
        parser.error("--work-dir is required")
    problem = work_dir_problem(args.work_dir)
    if problem:
        parser.error(problem)
    args.work_dir.mkdir(parents=True, exist_ok=True)
    rows = {spec.stem: process_dump(spec, args.work_dir, args.symbols, args.timeout)
            for spec in specs}
    write_outputs(args.work_dir, rows)
    print_summary(rows)
    return 1 if any_wrong(rows) else 0


if __name__ == "__main__":
    sys.exit(main())
