"""End-to-end non-regression guard: baseline vs candidate ``pakunoda extract``.

Proves that a change to the pipeline leaves results and timing alone on dumps
where BTF and kallsyms are present.  Baseline and candidate are selected
*purely* by ``PYTHONPATH`` (``python3 -m pakunoda`` resolves whichever tree is
first), and every run records which ``pakunoda/__init__.py`` it actually
imported, so a shadowing editable install cannot pass itself off as either.

Usage::

    nonregression_guard.py run --label baseline --pythonpath BASE \\
        --dumps-file experiments/nonregression_dumps.txt --repeats 3 \\
        --work-dir W [--vol3] [--only SUBSTR ...]
    nonregression_guard.py run --label candidate --pythonpath REPO/src ...
    nonregression_guard.py run-pair --baseline-pythonpath BASE \\
        --candidate-pythonpath REPO/src --dumps-file ... --work-dir W ...
    nonregression_guard.py compare --work-dir W [--require-all] [--accepted FILE]

``run`` writes ``W/<label>/<dump_stem>/{isf.json, run.json}``.  ``run-pair``
writes the same layout for both labels, interleaving them per repeat (baseline
r0, candidate r0, baseline r1, ...) so machine drift lands on both sides; its
run.json files carry ``"interleaved": true``.  ``compare`` refuses (exit 2, no
verdict) when a run.json sits under the wrong label or a baseline/candidate
pair shares one PYTHONPATH; otherwise it diffs the two labels, prints a
report-only per-stage timing diff, and exits 1 when any per-class criterion
fails.

Accepted diffs.  ``compare --accepted FILE`` (opt-in; without it nothing
changes) tolerates differences an owner reviewed against a named older
baseline: per dump stem, symbols at pinned candidate addresses, metadata paths,
removed paths and warnings, and a timing allowance.  The row keeps its class
(reported as ``<class>+accepted``); a listed change that does not occur is a
note, never a failure.

Donor cache.  ``pakunoda`` reads its donor cache from ``PAKUNODA_CACHE_DIR``
(resolved once at import).  An *empty* cache would silently switch the donor
legs off, so each run instead gets a fresh directory holding read-only
symlinks to the donor *inputs* only (`DONOR_CACHE_INPUTS`); anything the run
writes lands in the fresh directory and is listed in ``run.json``.  Every run
also passes ``--offline`` so no donor is fetched mid-run (a fetch would mutate
the shared cache and make baseline and candidate see different inputs); the
manifest digest is checked before and after each run.

Dumps file format: one ``<class><TAB><path>`` per line, ``#`` comments allowed,
where class is ``identical``, ``additions_only`` or ``declines``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from _shared import ARM64_VOL3_PATH, X86_64_VOL3_PATH, vol3_location_args
from _shared import dump_container as dump_container  # re-exported: moved to _shared

EXPECTATION_CLASSES = ("identical", "additions_only", "declines")
TYPE_SECTIONS = ("user_types", "base_types", "enums")

#: Exact dotted metadata paths that differ between two honest runs.
VOLATILE_METADATA_PATHS = frozenset(
    {
        "producer.datetime",          # wall-clock stamp of the run
        "producer.version",           # producer version string
        "producer.pakunoda.version",  # pakunoda version string
        # Which tier *attributed* a page-cache System.map adoption. When an
        # earlier tier (data-symbol synthesis) answers first with the same
        # address, names leave this list while the ISF stays byte-identical:
        # debian-12 arm64, 2026-10-08, six names moved to synthesis, 0 symbol
        # diffs. Address changes are still caught by the ISF comparison.
        "metadata.system_map_adopted.symbols",  # as the run payload spells it
    }
)

#: A metadata key whose *name* contains one of these is ignored at any depth.
#: Reserved for provenance/bookkeeping keys the upcoming work will add.
VOLATILE_KEY_SUBSTRINGS = ("provenance", "refusal", "synthesized", "timing")

#: Entries of the real donor cache exposed (as symlinks) to each run.
DONOR_CACHE_INPUTS = ("profile_manifest.json", "isf_profiles", "donor_index.json.gz")
DEFAULT_DONOR_CACHE = Path.home() / ".cache" / "pakunoda"

#: The run payload (``--json`` stdout) fields kept in run.json and compared.
PAYLOAD_KEYS = (
    "success", "kernel_version", "architecture", "symbol_count", "type_count",
    "errors", "warnings", "metadata", "unusable_reason",
)

TIMING_REL_TOLERANCE = 1.03
TIMING_ABS_TOLERANCE_S = 0.5
EXTRACT_TIMEOUT_S = 3600
VOL3_TIMEOUT_S = 3600
STDERR_TAIL_LINES = 30

VOL3_BY_ARCH = {
    "x86_64": X86_64_VOL3_PATH,
    "arm64": ARM64_VOL3_PATH,
}


# ---------------------------------------------------------------------------
# Dumps file
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DumpEntry:
    """One line of the dumps file."""

    expectation: str
    path: Path

    @property
    def stem(self) -> str:
        return dump_stem(self.path)


def dump_stem(path: Path) -> str:
    """The dump's file name without its container extension."""
    name = path.name
    for suffix in (".lime", ".raw", ".elf", ".img", ".mem", ".vmem"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def parse_dumps_file(text: str) -> list[DumpEntry]:
    """Parse ``<class><TAB><path>`` lines; paths may contain spaces."""
    entries = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or parts[0] not in EXPECTATION_CLASSES:
            raise ValueError(f"dumps file line {lineno}: expected '<class>\\t<path>': {raw!r}")
        entries.append(DumpEntry(parts[0], Path(os.path.expanduser(parts[1].strip()))))
    return entries


# ---------------------------------------------------------------------------
# Pure comparison
# ---------------------------------------------------------------------------


def is_volatile_metadata_path(path: str) -> bool:
    """True when *path* (dotted) is on the named metadata allowlist."""
    if path in VOLATILE_METADATA_PATHS:
        return True
    return any(
        sub in key.lower() for key in path.split(".") for sub in VOLATILE_KEY_SUBSTRINGS
    )


def flatten(value: Any, prefix: str = "") -> dict[str, Any]:
    """Dicts flattened to dotted paths; lists and scalars are leaves."""
    if not isinstance(value, Mapping) or (prefix and not value):
        return {prefix: value}
    out: dict[str, Any] = {}
    for key, child in value.items():
        out.update(flatten(child, f"{prefix}.{key}" if prefix else str(key)))
    return out


@dataclass(frozen=True)
class MetadataDiff:
    """Metadata differences split by whether the allowlist covers them."""

    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)
    ignored: list[tuple[str, bool]] = field(default_factory=list)  # (path, differs)

    @property
    def count(self) -> int:
        return len(self.added) + len(self.removed) + len(self.changed)


def diff_metadata(base: Any, cand: Any) -> MetadataDiff:
    """Diff two metadata trees, routing allowlisted paths to `ignored`."""
    flat_b, flat_c = flatten(base or {}), flatten(cand or {})
    diff = MetadataDiff()
    for path in sorted(set(flat_b) | set(flat_c)):
        differs = flat_b.get(path, _MISSING) != flat_c.get(path, _MISSING)
        if is_volatile_metadata_path(path):
            diff.ignored.append((path, differs))
        elif path not in flat_b:
            diff.added.append(path)
        elif path not in flat_c:
            diff.removed.append(path)
        elif differs:
            diff.changed.append(path)
    return diff


_MISSING = object()


@dataclass(frozen=True)
class KeyedDiff:
    """Added / removed / changed names between two name-keyed mappings."""

    added: list[str]
    removed: list[str]
    changed: list[str]

    @property
    def count(self) -> int:
        return len(self.added) + len(self.removed) + len(self.changed)


def diff_keyed(base: Mapping[str, Any], cand: Mapping[str, Any]) -> KeyedDiff:
    """Diff two name-keyed ISF sections entry by entry."""
    shared = base.keys() & cand.keys()
    return KeyedDiff(
        added=sorted(cand.keys() - base.keys()),
        removed=sorted(base.keys() - cand.keys()),
        changed=sorted(n for n in shared if base[n] != cand[n]),
    )


@dataclass(frozen=True)
class IsfDiff:
    """Normalized ISF comparison: symbols, the three type sections, metadata."""

    symbols: KeyedDiff
    types: dict[str, KeyedDiff]
    metadata: MetadataDiff

    @property
    def type_diff_count(self) -> int:
        return sum(d.count for d in self.types.values())

    @property
    def types_added_only(self) -> bool:
        return all(not d.removed and not d.changed for d in self.types.values())


def normalize_symbols(symbols: Mapping[str, Any]) -> dict[str, Any]:
    """name -> the symbol entry (address, type, and any other field)."""
    return {name: dict(entry) for name, entry in symbols.items()}


def diff_isf(base: Mapping[str, Any], cand: Mapping[str, Any]) -> IsfDiff:
    """Compare exactly symbols, user_types, base_types, enums and metadata."""
    return IsfDiff(
        symbols=diff_keyed(
            normalize_symbols(base.get("symbols", {})),
            normalize_symbols(cand.get("symbols", {})),
        ),
        types={s: diff_keyed(base.get(s, {}), cand.get(s, {})) for s in TYPE_SECTIONS},
        metadata=diff_metadata(base.get("metadata"), cand.get("metadata")),
    )


def timing_passes(base_median: float, cand_median: float, allowance: float = 0.0) -> bool:
    """Candidate median within max(3 %, 0.5 s) of the baseline median, plus *allowance*."""
    limit = max(base_median * TIMING_REL_TOLERANCE, base_median + TIMING_ABS_TOLERANCE_S)
    return cand_median <= limit + allowance


def metadata_failures(diff: MetadataDiff, expectation: str, where: str) -> list[str]:
    """Failures from a metadata diff; additions_only tolerates added keys."""
    bad = diff.removed + diff.changed
    if expectation != "additions_only":
        bad = diff.added + bad
    return [f"{where} metadata diff outside allowlist: {p}" for p in bad]


def isf_failures(diff: IsfDiff, expectation: str) -> list[str]:
    """Per-class criteria applied to an ISF diff."""
    fails: list[str] = []
    sym = diff.symbols
    if sym.removed:
        fails.append(f"{len(sym.removed)} symbols removed")
    if sym.changed:
        fails.append(f"{len(sym.changed)} symbols changed")
    if expectation == "identical" and sym.added:
        fails.append(f"{len(sym.added)} symbols added (class 'identical')")
    if expectation == "identical" and diff.type_diff_count:
        fails.append(f"{diff.type_diff_count} type diffs")
    if expectation == "additions_only" and not diff.types_added_only:
        fails.append("types removed or changed")
    fails += metadata_failures(diff.metadata, expectation, "ISF")
    return fails


def declines_failures(base_exit: int, cand_exit: int, cand_has_isf: bool) -> list[str]:
    """A 'declines' dump must decline the same way in both runs."""
    fails = []
    if base_exit == 0 or cand_exit == 0:
        fails.append(f"expected a decline, got exit {base_exit} -> {cand_exit}")
    if base_exit != cand_exit:
        fails.append(f"exit code changed {base_exit} -> {cand_exit}")
    if cand_has_isf:
        fails.append("candidate wrote an ISF on a declining dump")
    return fails


# ---------------------------------------------------------------------------
# Accepted diffs (``compare --accepted``)
# ---------------------------------------------------------------------------

ACCEPTED_FILE_KEYS = frozenset({"baseline_commit", "rows"})
ACCEPTED_ENTRY_KEYS = frozenset({
    "reason", "symbols_added", "symbols_changed", "metadata_paths",
    "metadata_removed", "warnings_removed", "timing_allowance_s",
})


@dataclass(frozen=True)
class AcceptedDiff:
    """Owner-pinned differences one dump may show against an older baseline.

    Each field narrows a tolerance to exactly what was reviewed: a symbol only
    at its pinned candidate address, a metadata path by exact name (or by
    prefix when the entry ends in ``.``), a removed path only while it stays
    absent, a removed warning only by substring.
    """

    reason: str
    symbols_added: Mapping[str, int] = field(default_factory=dict)
    symbols_changed: Mapping[str, int] = field(default_factory=dict)
    metadata_paths: tuple[str, ...] = ()
    metadata_removed: tuple[str, ...] = ()
    warnings_removed: tuple[str, ...] = ()
    timing_allowance_s: float = 0.0

    def covers_metadata_path(self, path: str) -> bool:
        return any(metadata_path_matches(entry, path) for entry in self.metadata_paths)


@dataclass(frozen=True)
class AcceptedFile:
    """The whole ``--accepted`` file: rows keyed by dump stem."""

    baseline_commit: str
    rows: Mapping[str, AcceptedDiff]


def metadata_path_matches(entry: str, path: str) -> bool:
    """A trailing ``.`` makes *entry* a prefix; otherwise it must match exactly."""
    return path.startswith(entry) if entry.endswith(".") else path == entry


def load_accepted_file(path: Path) -> AcceptedFile:
    """Parse an accepted-diff file; unknown keys or bad values raise ValueError."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, Mapping):
        raise ValueError(f"{path}: expected a JSON object")
    _reject_unknown_keys(data, ACCEPTED_FILE_KEYS, str(path))
    rows = data.get("rows", {})
    if not isinstance(rows, Mapping):
        raise ValueError(f"{path}: 'rows' must be an object keyed by dump stem")
    return AcceptedFile(str(data.get("baseline_commit", "")),
                        {stem: parse_accepted_entry(stem, raw) for stem, raw in rows.items()})


ACCEPTED_ADDRESS_MAP_KEYS = ("symbols_added", "symbols_changed")
ACCEPTED_STRING_LIST_KEYS = ("metadata_paths", "metadata_removed", "warnings_removed")


def parse_accepted_entry(stem: str, raw: Any) -> AcceptedDiff:
    if not isinstance(raw, Mapping):
        raise ValueError(f"{stem}: accepted entry must be an object")
    _reject_unknown_keys(raw, ACCEPTED_ENTRY_KEYS, stem)
    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason:
        raise ValueError(f"{stem}: 'reason' must be a non-empty string")
    added, changed = (_address_map(raw.get(key, {}), f"{stem}.{key}")
                      for key in ACCEPTED_ADDRESS_MAP_KEYS)
    paths, removed, warnings = (_string_tuple(raw.get(key, []), f"{stem}.{key}")
                                for key in ACCEPTED_STRING_LIST_KEYS)
    allowance = _allowance(raw.get("timing_allowance_s", 0.0), stem)
    return AcceptedDiff(reason, added, changed, paths, removed, warnings, allowance)


def _reject_unknown_keys(raw: Mapping[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ValueError(f"{where}: unknown key(s) {', '.join(unknown)}")


def _address_map(raw: Any, where: str) -> dict[str, int]:
    if not isinstance(raw, Mapping):
        raise ValueError(f"{where}: expected an object of name -> address")
    return {str(name): parse_address(value, f"{where}.{name}") for name, value in raw.items()}


def parse_address(value: Any, where: str) -> int:
    """A non-negative int, or a string ``int(s, 0)`` accepts (``0x...`` or decimal)."""
    if isinstance(value, int) and not isinstance(value, bool):
        address = value
    elif isinstance(value, str):
        try:
            address = int(value, 0)
        except ValueError:
            raise ValueError(f"{where}: bad address {value!r}") from None
    else:
        raise ValueError(f"{where}: bad address {value!r}")
    if address < 0:
        raise ValueError(f"{where}: negative address {value!r}")
    return address


def _string_tuple(raw: Any, where: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(x, str) and x for x in raw):
        raise ValueError(f"{where}: expected a list of non-empty strings")
    return tuple(raw)


def _allowance(raw: Any, stem: str) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or raw < 0:
        raise ValueError(f"{stem}: 'timing_allowance_s' must be a non-negative number")
    return float(raw)


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------


def file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def make_shadow_cache(cache_dir: Path, donor_cache: Path | None) -> list[str]:
    """Fresh cache dir with symlinks to the donor inputs; returns linked names."""
    cache_dir.mkdir(parents=True)
    linked = []
    for name in DONOR_CACHE_INPUTS if donor_cache else ():
        assert donor_cache is not None
        if (donor_cache / name).exists():
            (cache_dir / name).symlink_to(donor_cache / name)
            linked.append(name)
    return linked


def new_cache_entries(cache_dir: Path, linked: Iterable[str]) -> list[str]:
    """Anything the run created in its fresh cache dir (beyond our symlinks)."""
    skip = set(linked)
    return sorted(
        str(p.relative_to(cache_dir)) for p in cache_dir.rglob("*")
        if p.relative_to(cache_dir).parts[0] not in skip
    )


def tail(text: str, lines: int = STDERR_TAIL_LINES) -> str:
    return "\n".join(text.splitlines()[-lines:])


def run_env(pythonpath: str, cache_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = pythonpath
    env["PAKUNODA_CACHE_DIR"] = str(cache_dir)
    return env


def resolve_pakunoda(pythonpath: str) -> dict[str, str]:
    """Which pakunoda the given PYTHONPATH actually imports, and its version."""
    probe = "import pakunoda; print(pakunoda.__file__); print(pakunoda.__version__)"
    env = dict(os.environ, PYTHONPATH=pythonpath)
    out = subprocess.run(
        [sys.executable, "-c", probe], env=env, capture_output=True, text=True, check=True,
    ).stdout.splitlines()
    return {"file": out[0], "version": out[1]}


def parse_payload(stdout: str) -> dict[str, Any]:
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        return {}
    return payload if isinstance(payload, dict) else {}


def extract_once(
    dump: Path, isf_out: Path, pythonpath: str, cache_dir: Path, *, online: bool
) -> tuple[subprocess.CompletedProcess[str], float]:
    cmd = [sys.executable, "-m", "pakunoda", "extract", str(dump), "--json", "-o", str(isf_out)]
    if not online:
        cmd.append("--offline")
    started = time.perf_counter()
    proc = subprocess.run(
        cmd, env=run_env(pythonpath, cache_dir), capture_output=True, text=True,
        timeout=EXTRACT_TIMEOUT_S, check=False,
    )
    return proc, round(time.perf_counter() - started, 3)


def one_repeat(
    entry: DumpEntry, out_dir: Path, index: int, args: argparse.Namespace
) -> tuple[dict[str, Any], dict[str, Any], Path]:
    """Run one extraction; returns (repeat record, payload, isf path)."""
    cache_dir = out_dir / f"cache_r{index}"
    shutil.rmtree(cache_dir, ignore_errors=True)
    linked = make_shadow_cache(cache_dir, args.donor_cache)
    manifest = (args.donor_cache or cache_dir) / "profile_manifest.json"
    manifest_before = file_sha256(manifest)
    isf_out = out_dir / f"isf_r{index}.json"
    isf_out.unlink(missing_ok=True)
    proc, wall = extract_once(entry.path, isf_out, args.pythonpath, cache_dir, online=args.online)
    payload = parse_payload(proc.stdout)
    record = {
        "repeat": index, "wall_seconds": wall, "exit_code": proc.returncode,
        "stderr_tail": tail(proc.stderr), "timings": payload.get("timings", {}),
        "isf_written": isf_out.is_file(), "cache_linked": linked,
        "cache_new_entries": new_cache_entries(cache_dir, linked),
        "donor_manifest_unchanged": manifest_before == file_sha256(manifest),
    }
    return record, payload, isf_out


def canonical_isf_digest(path: Path) -> str | None:
    """Digest of the compared ISF sections (metadata allowlist applied)."""
    if not path.is_file():
        return None
    isf = json.loads(path.read_text(encoding="utf-8"))
    meta = {k: v for k, v in flatten(isf.get("metadata", {})).items()
            if not is_volatile_metadata_path(k)}
    body = {s: isf.get(s, {}) for s in ("symbols", *TYPE_SECTIONS)}
    blob = json.dumps([body, meta], sort_keys=True, default=str).encode()
    return hashlib.sha256(blob).hexdigest()


def warm_page_cache(path: Path) -> float:
    """Read *path* once, untimed, so repeat 0 is not a cold-cache outlier."""
    started = time.perf_counter()
    with path.open("rb") as fh:
        while fh.read(1 << 24):
            pass
    return round(time.perf_counter() - started, 3)


def label_dir(entry: DumpEntry, args: argparse.Namespace) -> Path:
    """``<work-dir>/<label>/<dump stem>``; pure, creates nothing."""
    out_dir: Path = args.work_dir / args.label / entry.stem
    return out_dir


def label_out_dir(entry: DumpEntry, args: argparse.Namespace) -> Path:
    """``<work-dir>/<label>/<dump stem>``, created on demand."""
    out_dir = label_dir(entry, args)
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir


@dataclass
class RepeatSeries:
    """The repeats one label has run on one dump so far."""

    repeats: list[dict[str, Any]] = field(default_factory=list)
    digests: list[str | None] = field(default_factory=list)
    payload: dict[str, Any] = field(default_factory=dict)


def execute_repeat(
    entry: DumpEntry, args: argparse.Namespace, index: int, series: RepeatSeries
) -> None:
    """Run repeat *index* under ``args.label``; repeat 0's ISF becomes ``isf.json``."""
    out_dir = label_out_dir(entry, args)
    record, rep_payload, isf_out = one_repeat(entry, out_dir, index, args)
    series.repeats.append(record)
    series.digests.append(canonical_isf_digest(isf_out))
    if index == 0:
        series.payload = rep_payload
        final = out_dir / "isf.json"
        final.unlink(missing_ok=True)
        if isf_out.is_file():
            isf_out.replace(final)
    else:
        isf_out.unlink(missing_ok=True)
    print(f"  [{entry.stem}] {args.label} r{index}: exit {record['exit_code']} "
          f"{record['wall_seconds']:.2f}s", flush=True)


def run_dump(entry: DumpEntry, args: argparse.Namespace, pak: dict[str, str]) -> dict[str, Any]:
    warm_seconds = warm_page_cache(entry.path) if args.warm_page_cache else None
    series = RepeatSeries()
    for index in range(args.repeats):
        execute_repeat(entry, args, index, series)
    return assemble_run_record(entry, args, pak, warm_seconds, series)


def assemble_run_record(
    entry: DumpEntry, args: argparse.Namespace, pak: dict[str, str],
    warm_seconds: float | None, series: RepeatSeries,
) -> dict[str, Any]:
    """The ``run.json`` body for one label on one dump."""
    repeats, digests, payload = series.repeats, series.digests, series.payload
    out_dir = label_dir(entry, args)
    return {
        "label": args.label, "pythonpath": args.pythonpath, "pakunoda": pak,
        "dump": str(entry.path), "expectation": entry.expectation,
        "online": args.online, "page_cache_warmup_seconds": warm_seconds,
        "interleaved": bool(args.interleaved),
        "repeats": repeats,
        "exit_code": repeats[0]["exit_code"],
        "exit_codes": [r["exit_code"] for r in repeats],
        "median_wall_seconds": statistics.median(r["wall_seconds"] for r in repeats),
        "repeat_isf_digests": digests,
        "repeats_deterministic": len(set(digests)) == 1,
        "payload": {k: payload.get(k) for k in PAYLOAD_KEYS if k in payload},
        "symbol_count": payload.get("symbol_count"),
        "isf_symbol_count": isf_symbol_count(out_dir / "isf.json"),
    }


def isf_symbol_count(path: Path) -> int | None:
    """Symbols in the written ISF (the payload's count is 0 on the donor leg)."""
    isf = load_isf(path)
    return None if isf is None else len(isf.get("symbols", {}))


# ---------------------------------------------------------------------------
# Volatility 3
# ---------------------------------------------------------------------------


def vol3_arch(record: Mapping[str, Any], dump: Path) -> str:
    arch = str((record.get("payload") or {}).get("architecture") or "").lower()
    if arch in ("arm64", "aarch64") or any(t in dump.name for t in ("arm64", "aarch64")):
        return "arm64"
    return "x86_64"


def vol3_command(vol_py: Path, symbols: Path, cache: Path, dump: Path) -> list[str]:
    location = vol3_location_args(dump)
    return [sys.executable, str(vol_py), "-q", "-r", "json", "--offline",
            "--cache-path", str(cache), "-s", str(symbols), *location,
            "linux.pslist.PsList"]


def count_rows(stdout: str) -> int | None:
    try:
        rows = json.loads(stdout)
    except json.JSONDecodeError:
        return None
    return len(rows) if isinstance(rows, list) else None


def run_vol3(record: Mapping[str, Any], out_dir: Path) -> dict[str, Any]:
    """pslist on the ISF, from a fresh symbols dir and a fresh Vol3 cache."""
    isf = out_dir / "isf.json"
    dump = Path(str(record["dump"]))
    if not isf.is_file():
        return {"skipped": "no ISF"}
    tag = uuid.uuid4().hex[:12]
    symbols, cache = out_dir / f"vol3_symbols_{tag}", out_dir / f"vol3_cache_{tag}"
    (symbols / "linux").mkdir(parents=True)
    cache.mkdir()
    shutil.copyfile(isf, symbols / "linux" / f"{dump_stem(dump)}_{tag}.json")
    arch = vol3_arch(record, dump)
    cmd = vol3_command(VOL3_BY_ARCH[arch], symbols, cache, dump)
    started = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=VOL3_TIMEOUT_S,
                          check=False)
    return {"arch": arch, "command": cmd, "exit_code": proc.returncode,
            "rows": count_rows(proc.stdout), "stderr_tail": tail(proc.stderr),
            "wall_seconds": round(time.perf_counter() - started, 3)}


# ---------------------------------------------------------------------------
# compare
# ---------------------------------------------------------------------------


def load_isf(path: Path) -> dict[str, Any] | None:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


@dataclass
class DumpVerdict:
    stem: str
    expectation: str
    failures: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    row: dict[str, str] = field(default_factory=dict)
    accepted: AcceptedDiff | None = None

    @property
    def class_label(self) -> str:
        """The expectation class, marked when an accepted-diff entry applied."""
        return self.expectation + ("+accepted" if self.accepted is not None else "")


def compare_results(
    stem: str, base_run: Mapping[str, Any], cand_run: Mapping[str, Any],
    base_isf: Mapping[str, Any] | None, cand_isf: Mapping[str, Any] | None,
    accepted: AcceptedDiff | None = None,
) -> DumpVerdict:
    """Apply the dump's expectation class (and any accepted diff) to one pair."""
    v = DumpVerdict(stem, str(base_run["expectation"]))
    b_exit, c_exit = int(base_run["exit_code"]), int(cand_run["exit_code"])
    b_med = float(base_run["median_wall_seconds"])
    c_med = float(cand_run["median_wall_seconds"])
    v.row = {"exit": f"{b_exit}->{c_exit}", "median_s": f"{b_med:.2f}->{c_med:.2f}"}
    if v.expectation == "declines":
        v.failures += declines_failures(b_exit, c_exit, cand_isf is not None)
        return v
    _mark_accepted(v, accepted)
    if b_exit != c_exit:
        v.failures.append(f"exit code changed {b_exit} -> {c_exit}")
    v.failures += timing_failures(b_med, c_med, accepted.timing_allowance_s if accepted else 0.0)
    isfs = (base_isf, cand_isf)
    isf_diff = diff_isf_pair(isfs)
    pins = pin_outcome(isf_diff, accepted, isfs)  # once per dump; payload and ISF checks share it
    _compare_payload_metadata(v, base_run, cand_run, isfs, pins)
    _compare_vol3(v, base_run, cand_run)
    if isf_diff is None:
        if (base_isf is None) != (cand_isf is None):
            v.failures.append("ISF present in only one run")
        return v
    _apply_isf_diff(v, isf_diff, pins)
    return v


def diff_isf_pair(isfs: IsfPair) -> IsfDiff | None:
    """`diff_isf` of both ISFs, or None when either run emitted none."""
    base, cand = isfs
    return None if base is None or cand is None else diff_isf(base, cand)


def _mark_accepted(v: DumpVerdict, accepted: AcceptedDiff | None) -> None:
    if accepted is not None:
        v.accepted = accepted
        v.notes.append(f"accepted diff applied: {accepted.reason}")


def timing_failures(b_med: float, c_med: float, allowance: float) -> list[str]:
    """A median wall-time regression beyond tolerance plus any accepted *allowance*."""
    if timing_passes(b_med, c_med, allowance):
        return []
    extra = f" (beyond the accepted +{allowance:.1f}s)" if allowance else ""
    return [f"timing regression: median {b_med:.2f}s -> {c_med:.2f}s{extra}"]


def _apply_isf_diff(v: DumpVerdict, diff: IsfDiff, pins: PinOutcome) -> None:
    sym = diff.symbols
    v.row.update({"+sym": str(len(sym.added)), "-sym": str(len(sym.removed)),
                  "~sym": str(len(sym.changed)), "types": str(diff.type_diff_count),
                  "meta": str(diff.metadata.count)})
    v.failures += isf_failures(without_pinned_symbols(diff, pins), v.expectation)
    v.notes += pins.notes
    if sym.added:
        v.notes.append(f"added symbols: {', '.join(sym.added[:50])}"
                       + (" ..." if len(sym.added) > 50 else ""))
    for name in sym.removed[:20]:
        v.notes.append(f"removed symbol: {name}")
    for name in sym.changed[:20]:
        v.notes.append(f"changed symbol: {name}")
    for section, d in diff.types.items():
        if d.count:
            v.notes.append(f"{section}: +{len(d.added)} -{len(d.removed)} ~{len(d.changed)} "
                           f"(e.g. {', '.join((d.added + d.removed + d.changed)[:5])})")
    v.notes += [f"ignored ISF metadata key: {p} ({'differs' if d else 'same'})"
                for p, d in diff.metadata.ignored]


def list_delta(base: Any, cand: Any) -> tuple[list[Any], list[Any]]:
    """Items only in *cand* and only in *base* (non-lists count as one item)."""
    b = base if isinstance(base, list) else [base]
    c = cand if isinstance(cand, list) else [cand]
    return [x for x in c if x not in b], [x for x in b if x not in c]


@dataclass(frozen=True)
class PayloadDelta:
    """One run-payload pair, diffed and flattened once."""

    diff: MetadataDiff
    flat_b: dict[str, Any]
    flat_c: dict[str, Any]

    @classmethod
    def of(cls, base: Mapping[str, Any], cand: Mapping[str, Any]) -> PayloadDelta:
        return cls(diff_metadata(base, cand), flatten(base), flatten(cand))

    @property
    def paths(self) -> list[str]:
        return self.diff.added + self.diff.removed + self.diff.changed


def payload_failures(
    base: Mapping[str, Any], cand: Mapping[str, Any], expectation: str,
    base_isf: Mapping[str, Any] | None = None, cand_isf: Mapping[str, Any] | None = None,
) -> tuple[list[str], list[str]]:
    """(failures, notes) for the run's ``--json`` payload outside the allowlist.

    On ``additions_only`` the consequences of an addition are expected, so they
    are listed rather than failed: a larger ``symbol_count`` and changed
    ``warnings``.  A smaller count or a *new* error still fails.  On every
    class, two removals are tolerated when the emitted ISFs prove them
    harmless (see `_anchor_removal_tolerated` and `_warning_removal_tolerated`).
    """
    return delta_failures(PayloadDelta.of(base, cand), expectation, (base_isf, cand_isf))


def delta_failures(
    delta: PayloadDelta, expectation: str, isfs: IsfPair,
    accepted: AcceptedDiff | None = None, pins: PinOutcome | None = None,
) -> tuple[list[str], list[str]]:
    """`payload_failures` over an already-diffed pair; *accepted* is consulted first."""
    fails, notes = [], []
    for path in delta.paths:
        new, gone = list_delta(delta.flat_b.get(path, []), delta.flat_c.get(path, []))
        notes += [f"run-payload {path}: + {str(x)[:240]}" for x in new]
        notes += [f"run-payload {path}: - {str(x)[:240]}" for x in gone]
        if not _payload_change_tolerated(path, delta, expectation, isfs, accepted, pins):
            fails.append(f"run-payload metadata diff outside allowlist: {path}")
    return fails, notes


IsfPair = tuple[Mapping[str, Any] | None, Mapping[str, Any] | None]

#: Run-payload prefix of the carved hardware anchor (pipeline HARDWARE_ANCHOR_KEY).
HARDWARE_ANCHOR_PREFIX = "metadata.hardware_anchor."
#: Run-payload path of the adopted KASLR slide (core.deshift KASLR_SHIFT_KEY).
KASLR_SHIFT_PATH = "metadata.kaslr_shift"
#: The ISF symbol the hardware anchor is carved from.
HARDWARE_ANCHOR_SYMBOL = "idt_table"
#: Opening of every "'<symbol>' was withheld, not merely absent" warning
#: (data_symbols STATIC_GLOBAL_WITHHELD_WARNING, CORROBORATION_*_WARNING, ...).
WITHHELD_WARNING_RE = re.compile(r"^'([^']+)' was withheld, not merely absent")


def _payload_change_tolerated(
    path: str, delta: PayloadDelta, expectation: str, isfs: IsfPair,
    accepted: AcceptedDiff | None, pins: PinOutcome | None,
) -> bool:
    flat_b, flat_c = delta.flat_b, delta.flat_c
    if accepted is not None and _accepted_payload_change(path, delta, isfs, accepted, pins):
        return True
    if _anchor_removal_tolerated(path, flat_b, flat_c, isfs):
        return True
    if path == "warnings" and _warning_removal_tolerated(flat_b, flat_c, isfs, accepted):
        return True
    if expectation != "additions_only":
        return False
    if path in ("symbol_count", "type_count"):
        return int(flat_c.get(path) or 0) >= int(flat_b.get(path) or 0)
    if path == "errors":
        return not list_delta(flat_b.get(path, []), flat_c.get(path, []))[0]
    return path == "warnings" or path not in flat_b


def isf_symbol_entry(isf: Mapping[str, Any] | None, name: str) -> Mapping[str, Any] | None:
    """The emitted symbol entry for *name* in *isf*, or None when absent."""
    entry = ((isf or {}).get("symbols") or {}).get(name)
    return entry if isinstance(entry, Mapping) else None


def isf_symbol_address(isf: Mapping[str, Any] | None, name: str) -> Any:
    """The emitted address of *name* in *isf*, or `_MISSING` when absent."""
    entry = isf_symbol_entry(isf, name)
    return _MISSING if entry is None else entry.get("address", _MISSING)


def _anchor_removal_tolerated(
    path: str, flat_b: Mapping[str, Any], flat_c: Mapping[str, Any], isfs: IsfPair
) -> bool:
    """A hardware anchor dropped wholesale while idt_table and the slide held.

    Only a *removal* qualifies: every anchor key is gone from the candidate,
    both ISFs emit ``idt_table`` at the same address, and the payload's
    ``kaslr_shift`` is unchanged (absent on both sides counts as unchanged).
    """
    if not path.startswith(HARDWARE_ANCHOR_PREFIX) or path not in flat_b:
        return False
    if any(p.startswith(HARDWARE_ANCHOR_PREFIX) for p in flat_c):
        return False
    if flat_b.get(KASLR_SHIFT_PATH, _MISSING) != flat_c.get(KASLR_SHIFT_PATH, _MISSING):
        return False
    base_addr = isf_symbol_address(isfs[0], HARDWARE_ANCHOR_SYMBOL)
    return base_addr is not _MISSING and base_addr == isf_symbol_address(
        isfs[1], HARDWARE_ANCHOR_SYMBOL)


def withheld_symbol(warning: Any) -> str | None:
    """The symbol a "'X' was withheld, not merely absent" warning names."""
    match = WITHHELD_WARNING_RE.match(warning) if isinstance(warning, str) else None
    return match.group(1) if match else None


def _warning_removal_tolerated(
    flat_b: Mapping[str, Any], flat_c: Mapping[str, Any], isfs: IsfPair,
    accepted: AcceptedDiff | None,
) -> bool:
    """Warnings only removed, each a resolved withheld one or an accepted one.

    A withheld warning is resolved when the candidate ISF now emits its
    symbol -- at the baseline ISF's address when the baseline emitted it too.
    An accepted one contains a ``warnings_removed`` substring of *accepted*.
    """
    listed = accepted.warnings_removed if accepted is not None else ()
    return _only_warnings_removed(
        flat_b, flat_c,
        lambda w: _withheld_symbol_resolved(withheld_symbol(w), isfs) or _warning_listed(w, listed))


def _only_warnings_removed(
    flat_b: Mapping[str, Any], flat_c: Mapping[str, Any], keep: Callable[[Any], bool]
) -> bool:
    """No warning added, at least one removed, and *keep* holds for every removed one."""
    new, gone = list_delta(flat_b.get("warnings", []), flat_c.get("warnings", []))
    return not new and bool(gone) and all(keep(w) for w in gone)


def _withheld_symbol_resolved(name: str | None, isfs: IsfPair) -> bool:
    if name is None:
        return False
    cand_addr = isf_symbol_address(isfs[1], name)
    base_addr = isf_symbol_address(isfs[0], name)
    return cand_addr is not _MISSING and base_addr in (_MISSING, cand_addr)


# --- accepted-diff judging ---------------------------------------------------


def _accepted_payload_change(
    path: str, delta: PayloadDelta, isfs: IsfPair, accepted: AcceptedDiff,
    pins: PinOutcome | None,
) -> bool:
    """True when *accepted* pins this payload change; False defers to the class rules."""
    if accepted.covers_metadata_path(path):
        return True
    if path in accepted.metadata_removed:
        return path not in delta.flat_c
    if path == "symbol_count":
        count = int(delta.flat_c.get(path) or 0) - int(delta.flat_b.get(path) or 0)
        return count == len(pinned_additions_present(pins, accepted, isfs))
    return False


def _warning_listed(warning: Any, substrings: tuple[str, ...]) -> bool:
    return isinstance(warning, str) and any(s in warning for s in substrings)


@dataclass(frozen=True)
class PinOutcome:
    """How one dump's symbol diff met its accepted pins.

    *matched* are changed or added names at their pinned candidate address (a
    changed one keeping every other field); *mismatched* pairs ``"<kind> <name>"``
    with its pin; *unobserved* are pinned ``"<kind> <name>"`` that did not change.
    """

    matched: frozenset[str] = frozenset()
    mismatched: tuple[tuple[str, int], ...] = ()
    unobserved: tuple[str, ...] = ()

    @property
    def notes(self) -> list[str]:
        return ([f"accepted but not observed: {label}" for label in self.unobserved]
                + [f"accepted {label} does not match its pin {address:#x}"
                   for label, address in self.mismatched])


def pin_outcome(diff: IsfDiff | None, accepted: AcceptedDiff | None, isfs: IsfPair) -> PinOutcome:
    """Each pinned symbol of *accepted* judged against the dump's ISF *diff*."""
    if accepted is None or diff is None:
        return PinOutcome()
    matched: set[str] = set()
    mismatched: list[tuple[str, int]] = []
    unobserved: list[str] = []
    for kind, pinned, seen, holds in (
        ("symbols_added", accepted.symbols_added, set(diff.symbols.added), _at_pin),
        ("symbols_changed", accepted.symbols_changed, set(diff.symbols.changed),
         _moved_to_pin),
    ):
        for name, address in sorted(pinned.items()):
            if name not in seen:
                unobserved.append(f"{kind} {name}")
            elif holds(name, address, isfs):
                matched.add(name)
            else:
                mismatched.append((f"{kind} {name}", address))
    return PinOutcome(frozenset(matched), tuple(mismatched), tuple(unobserved))


def _at_pin(name: str, address: int, isfs: IsfPair) -> bool:
    return bool(isf_symbol_address(isfs[1], name) == address)


def _moved_to_pin(name: str, address: int, isfs: IsfPair) -> bool:
    """At its pinned address and otherwise unchanged."""
    return _at_pin(name, address, isfs) and _same_except_address(name, isfs)


def _same_except_address(name: str, isfs: IsfPair) -> bool:
    base, cand = (dict(isf_symbol_entry(isf, name) or {}) for isf in isfs)
    base.pop("address", None)
    cand.pop("address", None)
    return base == cand


def pinned_additions_present(
    pins: PinOutcome | None, accepted: AcceptedDiff, isfs: IsfPair
) -> list[str]:
    """Accepted added symbols the candidate emits at their pinned address (baseline lacks)."""
    matched = pins.matched if pins is not None else frozenset()
    return [name for name in sorted(matched & accepted.symbols_added.keys())
            if isf_symbol_address(isfs[0], name) is _MISSING]


def without_pinned_symbols(diff: IsfDiff, pins: PinOutcome) -> IsfDiff:
    """*diff* with the symbol changes *pins* matched removed."""
    if not pins.matched:
        return diff
    sym = diff.symbols
    added = [n for n in sym.added if n not in pins.matched]
    changed = [n for n in sym.changed if n not in pins.matched]
    return IsfDiff(KeyedDiff(added, sym.removed, changed), diff.types, diff.metadata)


def accepted_payload_notes(accepted: AcceptedDiff | None, delta: PayloadDelta) -> list[str]:
    """Accepted payload changes the candidate does not show."""
    if accepted is None:
        return []
    flat_b, flat_c = delta.flat_b, delta.flat_c
    gone = list_delta(flat_b.get("warnings", []), flat_c.get("warnings", []))[1]
    unseen = [f"metadata_paths {p}" for p in accepted.metadata_paths
              if not any(metadata_path_matches(p, q) for q in delta.paths)]
    unseen += [f"metadata_removed {p}" for p in accepted.metadata_removed
               if p not in flat_b or p in flat_c]
    unseen += [f"warnings_removed {s!r}" for s in accepted.warnings_removed
               if not any(_warning_listed(w, (s,)) for w in gone)]
    return [f"accepted but not observed: {u}" for u in unseen]


def _compare_payload_metadata(
    v: DumpVerdict, base_run: Mapping[str, Any], cand_run: Mapping[str, Any],
    isfs: IsfPair, pins: PinOutcome,
) -> None:
    """The run's own ``--json`` metadata/warnings/errors, same allowlist."""
    delta = PayloadDelta.of(base_run.get("payload") or {}, cand_run.get("payload") or {})
    fails, notes = delta_failures(delta, v.expectation, isfs, v.accepted, pins)
    v.failures += fails
    v.notes += notes + accepted_payload_notes(v.accepted, delta)
    v.notes += [f"ignored run-payload key: {p} ({'differs' if d else 'same'})"
                for p, d in delta.diff.ignored if d]
    if not cand_run.get("repeats_deterministic", True):
        v.failures.append("candidate repeats produced different ISFs")


def _compare_vol3(v: DumpVerdict, base_run: Mapping[str, Any], cand_run: Mapping[str, Any]) -> None:
    b_rows = (base_run.get("vol3") or {}).get("rows")
    c_rows = (cand_run.get("vol3") or {}).get("rows")
    v.row["pslist"] = f"{b_rows}->{c_rows}"
    if b_rows is None or c_rows is None:
        return
    if c_rows < b_rows or (v.expectation == "identical" and c_rows != b_rows):
        v.failures.append(f"pslist rows {b_rows} -> {c_rows}")


def compare_dump(
    work: Path, stem: str, base_run: Mapping[str, Any], cand_run: Mapping[str, Any] | None,
    accepted: AcceptedDiff | None = None,
) -> DumpVerdict | None:
    """Verdict for *stem* from its already-loaded run.json bodies; None if no candidate."""
    if cand_run is None:
        return None
    base_dir, cand_dir = work / "baseline" / stem, work / "candidate" / stem
    return compare_results(stem, base_run, cand_run,
                           load_isf(base_dir / "isf.json"), load_isf(cand_dir / "isf.json"),
                           accepted)


TABLE_COLUMNS = ("exit", "median_s", "+sym", "-sym", "~sym", "types", "meta", "pslist")


def print_verdicts(verdicts: list[DumpVerdict], missing: list[str]) -> None:
    for v in verdicts:
        print(f"\n== {v.stem} [{v.class_label}]")
        for note in v.notes:
            print(f"   {note}")
        for fail in v.failures:
            print(f"   FAIL: {fail}")
    width = max([14, *(len(v.class_label) for v in verdicts)])
    print("\n" + " | ".join(["dump".ljust(44), "class".ljust(width), *TABLE_COLUMNS, "verdict"]))
    for v in verdicts:
        cells = [v.row.get(c, "-") for c in TABLE_COLUMNS]
        print(" | ".join([v.stem[:44].ljust(44), v.class_label.ljust(width), *cells,
                          "FAIL" if v.failures else "PASS"]))
    for stem in missing:
        print(f"{stem[:44].ljust(44)} | not run for candidate")


def read_runs(work: Path, label: str) -> dict[str, dict[str, Any]]:
    """stem -> run.json for every dump under ``<work>/<label>``."""
    label_dir = work / label
    if not label_dir.is_dir():
        return {}
    return {p.name: json.loads((p / "run.json").read_text(encoding="utf-8"))
            for p in sorted(label_dir.iterdir()) if (p / "run.json").is_file()}


def provenance_errors(
    base_runs: Mapping[str, Mapping[str, Any]], cand_runs: Mapping[str, Mapping[str, Any]]
) -> list[str]:
    """Reasons the two run sets cannot be compared honestly.

    A run.json under the wrong label directory, or a baseline/candidate pair
    produced from the same PYTHONPATH, means one side was copied from the
    other; any verdict over it would be fiction.
    """
    errors = []
    for label, runs in (("baseline", base_runs), ("candidate", cand_runs)):
        errors += [f"{label}/{stem}/run.json has label {run.get('label')!r}, "
                   f"expected {label!r}"
                   for stem, run in runs.items() if run.get("label") != label]
    for stem in sorted(base_runs.keys() & cand_runs.keys()):
        path = base_runs[stem].get("pythonpath")
        if path == cand_runs[stem].get("pythonpath"):
            errors.append(f"{stem}: baseline and candidate share pythonpath {path!r}")
    return errors


STAGE_DIFF_TOP_N = 8


def median_stage_timings(run: Mapping[str, Any]) -> dict[str, float]:
    """stage -> median seconds over the run's repeats (stages absent stay absent)."""
    samples: dict[str, list[float]] = {}
    for rep in run.get("repeats") or []:
        for stage, seconds in (rep.get("timings") or {}).items():
            samples.setdefault(stage, []).append(float(seconds))
    return {stage: statistics.median(vals) for stage, vals in samples.items()}


def stage_timing_diff(
    base_run: Mapping[str, Any], cand_run: Mapping[str, Any], top_n: int = STAGE_DIFF_TOP_N
) -> list[tuple[str, float | None, float | None, float]]:
    """(stage, base median, cand median, delta) by descending |delta|, top *top_n*.

    A stage missing on one side counts as 0 s for the delta only.
    """
    base, cand = median_stage_timings(base_run), median_stage_timings(cand_run)
    rows = [(s, base.get(s), cand.get(s), (cand.get(s) or 0.0) - (base.get(s) or 0.0))
            for s in base.keys() | cand.keys()]
    rows.sort(key=lambda r: (-abs(r[3]), r[0]))
    return rows[:top_n]


def format_stage_diff(stem: str, rows: list[tuple[str, float | None, float | None, float]]) -> str:
    """Report block for one dump's per-stage timing diff (report only, no verdict)."""
    def cell(value: float | None) -> str:
        return "-" if value is None else f"{value:.3f}"
    lines = [f"-- {stem}: per-stage median seconds base -> cand (delta)"]
    lines += [f"   {stage:<32} {cell(b):>9} -> {cell(c):>9} ({d:+.3f})"
              for stage, b, c, d in rows]
    if not rows:
        lines.append("   (no stage timings recorded)")
    return "\n".join(lines)


def print_stage_diffs(
    base_runs: Mapping[str, Mapping[str, Any]], cand_runs: Mapping[str, Mapping[str, Any]]
) -> None:
    print("\nPer-stage timing diff (report only; verdict uses total median wall time)")
    for stem in sorted(base_runs.keys() & cand_runs.keys()):
        print(format_stage_diff(stem, stage_timing_diff(base_runs[stem], cand_runs[stem])))


def compare_all(
    work: Path, base_runs: Mapping[str, Mapping[str, Any]],
    cand_runs: Mapping[str, Mapping[str, Any]], accepted: AcceptedFile | None,
) -> tuple[list[DumpVerdict], list[str]]:
    """(verdicts, stems not run for the candidate) over every baseline dump."""
    rows = accepted.rows if accepted is not None else {}
    verdicts, missing = [], []
    for stem in sorted(base_runs):
        verdict = compare_dump(work, stem, base_runs[stem], cand_runs.get(stem), rows.get(stem))
        if verdict is None:
            missing.append(stem)
        else:
            verdicts.append(verdict)
    return verdicts, missing


def unapplied_accepted_rows(accepted: AcceptedFile, verdicts: list[DumpVerdict]) -> list[str]:
    """Accepted rows that judged nothing: stem not compared, or a ``declines`` row."""
    classes = {v.stem: v.expectation for v in verdicts}
    unapplied = [(stem, "not compared") for stem in accepted.rows if stem not in classes]
    unapplied += [(stem, "class declines") for stem in accepted.rows
                  if classes.get(stem) == "declines"]
    return [f"accepted row not applied: {stem} ({why})" for stem, why in sorted(unapplied)]


def print_accepted_trailer(path: Path, accepted: AcceptedFile, verdicts: list[DumpVerdict]) -> None:
    print(f"Accepted-diff file: {path} (baseline_commit {accepted.baseline_commit})")
    for note in unapplied_accepted_rows(accepted, verdicts):
        print(f"   {note}")


def cmd_compare(args: argparse.Namespace) -> int:
    try:
        accepted = None if args.accepted is None else load_accepted_file(args.accepted)
    except (OSError, ValueError) as exc:
        print(f"ERROR: --accepted {args.accepted}: {exc}", file=sys.stderr)
        return 2
    base_runs = read_runs(args.work_dir, "baseline")
    cand_runs = read_runs(args.work_dir, "candidate")
    errors = provenance_errors(base_runs, cand_runs)
    if errors:
        for error in errors:
            print(f"ERROR: {error}")
        print("REFUSED: run.json provenance is inconsistent; no verdict produced.")
        return 2
    verdicts, missing = compare_all(args.work_dir, base_runs, cand_runs, accepted)
    print_verdicts(verdicts, missing)
    print_stage_diffs(base_runs, cand_runs)
    failed = any(v.failures for v in verdicts) or (args.require_all and bool(missing))
    print(f"\nRESULT: {'FAIL' if failed else 'PASS'} ({len(verdicts)} compared, "
          f"{len(missing)} not run for candidate)")
    print("Metadata allowlist: exact " + ", ".join(sorted(VOLATILE_METADATA_PATHS))
          + "; key substrings " + ", ".join(VOLATILE_KEY_SUBSTRINGS))
    if accepted is not None:
        print_accepted_trailer(args.accepted, accepted, verdicts)
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def selected_entries(args: argparse.Namespace) -> list[DumpEntry]:
    entries = parse_dumps_file(args.dumps_file.read_text(encoding="utf-8"))
    if args.only:
        entries = [e for e in entries if any(s in e.stem for s in args.only)]
    return entries


def resolve_own_pakunoda(label: str, pythonpath: str) -> dict[str, str] | None:
    """The pakunoda *pythonpath* imports, or None when it imports someone else's."""
    pak = resolve_pakunoda(pythonpath)
    print(f"{label}: pakunoda {pak['version']} from {pak['file']}", flush=True)
    if not Path(pak["file"]).resolve().is_relative_to(Path(pythonpath).resolve()):
        print(f"ERROR: PYTHONPATH {pythonpath} does not select its own pakunoda")
        return None
    return pak


def write_run_record(entry: DumpEntry, args: argparse.Namespace, record: dict[str, Any]) -> None:
    """Optionally add Vol3 pslist, then write ``<work>/<label>/<stem>/run.json``."""
    out_dir = label_out_dir(entry, args)
    if args.vol3:
        record["vol3"] = run_vol3(record, out_dir)
        print(f"  [{entry.stem}] {args.label} vol3 pslist rows: {record['vol3'].get('rows')}",
              flush=True)
    (out_dir / "run.json").write_text(json.dumps(record, indent=2, default=str),
                                      encoding="utf-8")


def present_entries(args: argparse.Namespace) -> tuple[list[DumpEntry], int]:
    """(selected dumps that exist, count of missing ones), printing each miss."""
    present, missing = [], 0
    for entry in selected_entries(args):
        if entry.path.exists():
            present.append(entry)
        else:
            print(f"MISSING: {entry.path}")
            missing += 1
    return present, missing


def cmd_run(args: argparse.Namespace) -> int:
    pak = resolve_own_pakunoda(args.label, args.pythonpath)
    if pak is None:
        return 2
    entries, missing = present_entries(args)
    for entry in entries:
        write_run_record(entry, args, run_dump(entry, args, pak))
    return 1 if missing else 0


PAIR_LABELS = ("baseline", "candidate")


def label_namespace(args: argparse.Namespace, label: str) -> argparse.Namespace:
    """A copy of the run-pair args specialised to one label."""
    return argparse.Namespace(**{
        **vars(args), "label": label, "interleaved": True,
        "pythonpath": args.baseline_pythonpath if label == "baseline"
        else args.candidate_pythonpath,
    })


def run_pair_dump(
    entry: DumpEntry, per_label: Mapping[str, argparse.Namespace],
    paks: Mapping[str, dict[str, str]], args: argparse.Namespace,
) -> None:
    """ABAB: baseline repeat i, then candidate repeat i, for every i."""
    warm_seconds = warm_page_cache(entry.path) if args.warm_page_cache else None
    series = {label: RepeatSeries() for label in PAIR_LABELS}
    for index in range(args.repeats):
        for label in PAIR_LABELS:
            execute_repeat(entry, per_label[label], index, series[label])
    for label in PAIR_LABELS:
        record = assemble_run_record(entry, per_label[label], paks[label], warm_seconds,
                                     series[label])
        write_run_record(entry, per_label[label], record)


def cmd_run_pair(args: argparse.Namespace) -> int:
    if args.baseline_pythonpath == args.candidate_pythonpath:
        print("ERROR: --baseline-pythonpath and --candidate-pythonpath are identical")
        return 2
    per_label = {label: label_namespace(args, label) for label in PAIR_LABELS}
    paks = {}
    for label, label_args in per_label.items():
        pak = resolve_own_pakunoda(label, label_args.pythonpath)
        if pak is None:
            return 2
        paks[label] = pak
    entries, missing = present_entries(args)
    for entry in entries:
        run_pair_dump(entry, per_label, paks, args)
    return 1 if missing else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="extract every dump under one PYTHONPATH")
    run.add_argument("--label", required=True, choices=("baseline", "candidate"))
    run.add_argument("--pythonpath", required=True)
    run.set_defaults(interleaved=False)
    add_run_options(run)
    pair = sub.add_parser("run-pair", help="baseline and candidate interleaved ABAB per repeat")
    pair.add_argument("--baseline-pythonpath", required=True)
    pair.add_argument("--candidate-pythonpath", required=True)
    add_run_options(pair)
    cmp_ = sub.add_parser("compare", help="diff baseline vs candidate")
    cmp_.add_argument("--work-dir", type=Path, required=True)
    cmp_.add_argument("--require-all", action="store_true",
                      help="fail when a baseline dump was not run for the candidate")
    cmp_.add_argument("--accepted", type=Path, default=None,
                      help="JSON of owner-pinned per-dump differences against an older "
                           "baseline (experiments/nonregression_accepted.json)")
    return parser


def add_run_options(run: argparse.ArgumentParser) -> None:
    """Options shared by ``run`` and ``run-pair``."""
    run.add_argument("--dumps-file", type=Path, required=True)
    run.add_argument("--repeats", type=int, default=3)
    run.add_argument("--work-dir", type=Path, required=True)
    run.add_argument("--vol3", action="store_true", help="also run Vol3 linux.pslist once")
    run.add_argument("--only", nargs="*", default=[], help="substrings of dump stems to run")
    run.add_argument("--no-warm-page-cache", dest="warm_page_cache", action="store_false",
                     help="skip the untimed full read of each dump before its repeats")
    run.add_argument("--online", action="store_true",
                     help="do not pass --offline (allows donor fetches; not reproducible)")
    run.add_argument("--donor-cache", type=Path, default=DEFAULT_DONOR_CACHE,
                     help="real donor cache whose inputs are symlinked into each fresh cache")
    run.add_argument("--no-donor-cache", dest="donor_cache", action="store_const", const=None,
                     help="give each run a fully empty cache dir (donor legs go dark)")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    commands = {"run": cmd_run, "run-pair": cmd_run_pair, "compare": cmd_compare}
    return commands[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
