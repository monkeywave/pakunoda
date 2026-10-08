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
    nonregression_guard.py compare --work-dir W [--require-all]

``run`` writes ``W/<label>/<dump_stem>/{isf.json, run.json}``.  ``compare``
diffs the two labels and exits 1 when any per-class criterion fails.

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
import shutil
import statistics
import subprocess
import sys
import time
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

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

VOL3_ROOT = Path(
    "/Users/danielbaier/Documents/projekte/paper/KeyLifespan_Paper/tls-haze/"
    "keylifespan/ipsec/volatility_versions"
)
VOL3_BY_ARCH = {
    "x86_64": VOL3_ROOT / "volatility3" / "vol.py",
    "arm64": VOL3_ROOT / "volatility3-arm64" / "vol.py",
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


def timing_passes(base_median: float, cand_median: float) -> bool:
    """Candidate median within max(3 %, 0.5 s) of the baseline median."""
    limit = max(base_median * TIMING_REL_TOLERANCE, base_median + TIMING_ABS_TOLERANCE_S)
    return cand_median <= limit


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


def run_dump(entry: DumpEntry, args: argparse.Namespace, pak: dict[str, str]) -> dict[str, Any]:
    out_dir = args.work_dir / args.label / entry.stem
    out_dir.mkdir(parents=True, exist_ok=True)
    warm_seconds = warm_page_cache(entry.path) if args.warm_page_cache else None
    repeats, digests = [], []
    payload: dict[str, Any] = {}
    for index in range(args.repeats):
        record, rep_payload, isf_out = one_repeat(entry, out_dir, index, args)
        repeats.append(record)
        digests.append(canonical_isf_digest(isf_out))
        if index == 0:
            payload = rep_payload
            final = out_dir / "isf.json"
            final.unlink(missing_ok=True)
            if isf_out.is_file():
                isf_out.replace(final)
        else:
            isf_out.unlink(missing_ok=True)
        print(f"  [{entry.stem}] r{index}: exit {record['exit_code']} "
              f"{record['wall_seconds']:.2f}s", flush=True)
    return {
        "label": args.label, "pythonpath": args.pythonpath, "pakunoda": pak,
        "dump": str(entry.path), "expectation": entry.expectation,
        "online": args.online, "page_cache_warmup_seconds": warm_seconds,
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


def dump_container(path: Path) -> str:
    with path.open("rb") as fh:
        magic = fh.read(4)
    if magic == b"EMiL":
        return "lime"
    if magic == b"\x7fELF":
        return "elf"
    return "raw"


def vol3_arch(record: Mapping[str, Any], dump: Path) -> str:
    arch = str((record.get("payload") or {}).get("architecture") or "").lower()
    if arch in ("arm64", "aarch64") or any(t in dump.name for t in ("arm64", "aarch64")):
        return "arm64"
    return "x86_64"


def vol3_command(vol_py: Path, symbols: Path, cache: Path, dump: Path) -> list[str]:
    location = (["-f", str(dump)] if dump_container(dump) != "raw"
                else ["--single-location", f"file://{dump}"])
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


def compare_results(
    stem: str, base_run: Mapping[str, Any], cand_run: Mapping[str, Any],
    base_isf: Mapping[str, Any] | None, cand_isf: Mapping[str, Any] | None,
) -> DumpVerdict:
    """Apply the dump's expectation class to one baseline/candidate pair."""
    v = DumpVerdict(stem, str(base_run["expectation"]))
    b_exit, c_exit = int(base_run["exit_code"]), int(cand_run["exit_code"])
    b_med = float(base_run["median_wall_seconds"])
    c_med = float(cand_run["median_wall_seconds"])
    v.row = {"exit": f"{b_exit}->{c_exit}", "median_s": f"{b_med:.2f}->{c_med:.2f}"}
    if v.expectation == "declines":
        v.failures += declines_failures(b_exit, c_exit, cand_isf is not None)
        return v
    if b_exit != c_exit:
        v.failures.append(f"exit code changed {b_exit} -> {c_exit}")
    if not timing_passes(b_med, c_med):
        v.failures.append(f"timing regression: median {b_med:.2f}s -> {c_med:.2f}s")
    _compare_payload_metadata(v, base_run, cand_run)
    _compare_vol3(v, base_run, cand_run)
    if base_isf is None or cand_isf is None:
        if (base_isf is None) != (cand_isf is None):
            v.failures.append("ISF present in only one run")
        return v
    _apply_isf_diff(v, diff_isf(base_isf, cand_isf))
    return v


def _apply_isf_diff(v: DumpVerdict, diff: IsfDiff) -> None:
    sym = diff.symbols
    v.row.update({"+sym": str(len(sym.added)), "-sym": str(len(sym.removed)),
                  "~sym": str(len(sym.changed)), "types": str(diff.type_diff_count),
                  "meta": str(diff.metadata.count)})
    v.failures += isf_failures(diff, v.expectation)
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


def payload_failures(
    base: Mapping[str, Any], cand: Mapping[str, Any], expectation: str
) -> tuple[list[str], list[str]]:
    """(failures, notes) for the run's ``--json`` payload outside the allowlist.

    On ``additions_only`` the consequences of an addition are expected, so they
    are listed rather than failed: a larger ``symbol_count`` and changed
    ``warnings``.  A smaller count or a *new* error still fails.
    """
    diff = diff_metadata(base, cand)
    flat_b, flat_c = flatten(base), flatten(cand)
    fails, notes = [], []
    for path in diff.added + diff.removed + diff.changed:
        new, gone = list_delta(flat_b.get(path, []), flat_c.get(path, []))
        notes += [f"run-payload {path}: + {str(x)[:240]}" for x in new]
        notes += [f"run-payload {path}: - {str(x)[:240]}" for x in gone]
        if not _payload_change_tolerated(path, flat_b, flat_c, expectation):
            fails.append(f"run-payload metadata diff outside allowlist: {path}")
    return fails, notes


def _payload_change_tolerated(
    path: str, flat_b: Mapping[str, Any], flat_c: Mapping[str, Any], expectation: str
) -> bool:
    if expectation != "additions_only":
        return False
    if path in ("symbol_count", "type_count"):
        return int(flat_c.get(path) or 0) >= int(flat_b.get(path) or 0)
    if path == "errors":
        return not list_delta(flat_b.get(path, []), flat_c.get(path, []))[0]
    return path == "warnings" or path not in flat_b


def _compare_payload_metadata(
    v: DumpVerdict, base_run: Mapping[str, Any], cand_run: Mapping[str, Any]
) -> None:
    """The run's own ``--json`` metadata/warnings/errors, same allowlist."""
    base, cand = base_run.get("payload") or {}, cand_run.get("payload") or {}
    fails, notes = payload_failures(base, cand, v.expectation)
    v.failures += fails
    v.notes += notes
    diff = diff_metadata(base, cand)  # only for the ignored-key listing
    v.notes += [f"ignored run-payload key: {p} ({'differs' if d else 'same'})"
                for p, d in diff.ignored if d]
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


def compare_dump(work: Path, stem: str) -> DumpVerdict | None:
    base_dir, cand_dir = work / "baseline" / stem, work / "candidate" / stem
    if not (cand_dir / "run.json").is_file():
        return None
    base_run = json.loads((base_dir / "run.json").read_text(encoding="utf-8"))
    cand_run = json.loads((cand_dir / "run.json").read_text(encoding="utf-8"))
    return compare_results(stem, base_run, cand_run,
                           load_isf(base_dir / "isf.json"), load_isf(cand_dir / "isf.json"))


TABLE_COLUMNS = ("exit", "median_s", "+sym", "-sym", "~sym", "types", "meta", "pslist")


def print_verdicts(verdicts: list[DumpVerdict], missing: list[str]) -> None:
    for v in verdicts:
        print(f"\n== {v.stem} [{v.expectation}]")
        for note in v.notes:
            print(f"   {note}")
        for fail in v.failures:
            print(f"   FAIL: {fail}")
    print("\n" + " | ".join(["dump".ljust(44), "class".ljust(14), *TABLE_COLUMNS, "verdict"]))
    for v in verdicts:
        cells = [v.row.get(c, "-") for c in TABLE_COLUMNS]
        print(" | ".join([v.stem[:44].ljust(44), v.expectation.ljust(14), *cells,
                          "FAIL" if v.failures else "PASS"]))
    for stem in missing:
        print(f"{stem[:44].ljust(44)} | not run for candidate")


def cmd_compare(args: argparse.Namespace) -> int:
    stems = sorted(p.name for p in (args.work_dir / "baseline").iterdir()
                   if (p / "run.json").is_file())
    verdicts, missing = [], []
    for stem in stems:
        verdict = compare_dump(args.work_dir, stem)
        if verdict is None:
            missing.append(stem)
        else:
            verdicts.append(verdict)
    print_verdicts(verdicts, missing)
    failed = any(v.failures for v in verdicts) or (args.require_all and bool(missing))
    print(f"\nRESULT: {'FAIL' if failed else 'PASS'} ({len(verdicts)} compared, "
          f"{len(missing)} not run for candidate)")
    print("Metadata allowlist: exact " + ", ".join(sorted(VOLATILE_METADATA_PATHS))
          + "; key substrings " + ", ".join(VOLATILE_KEY_SUBSTRINGS))
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def selected_entries(args: argparse.Namespace) -> list[DumpEntry]:
    entries = parse_dumps_file(args.dumps_file.read_text(encoding="utf-8"))
    if args.only:
        entries = [e for e in entries if any(s in e.stem for s in args.only)]
    return entries


def cmd_run(args: argparse.Namespace) -> int:
    pak = resolve_pakunoda(args.pythonpath)
    print(f"{args.label}: pakunoda {pak['version']} from {pak['file']}", flush=True)
    if not Path(pak["file"]).resolve().is_relative_to(Path(args.pythonpath).resolve()):
        print(f"ERROR: PYTHONPATH {args.pythonpath} does not select its own pakunoda")
        return 2
    missing = 0
    for entry in selected_entries(args):
        if not entry.path.exists():
            print(f"MISSING: {entry.path}")
            missing += 1
            continue
        record = run_dump(entry, args, pak)
        if args.vol3:
            record["vol3"] = run_vol3(record, args.work_dir / args.label / entry.stem)
            print(f"  [{entry.stem}] vol3 pslist rows: {record['vol3'].get('rows')}", flush=True)
        out = args.work_dir / args.label / entry.stem / "run.json"
        out.write_text(json.dumps(record, indent=2, default=str), encoding="utf-8")
    return 1 if missing else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="extract every dump under one PYTHONPATH")
    run.add_argument("--label", required=True, choices=("baseline", "candidate"))
    run.add_argument("--pythonpath", required=True)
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
    cmp_ = sub.add_parser("compare", help="diff baseline vs candidate")
    cmp_.add_argument("--work-dir", type=Path, required=True)
    cmp_.add_argument("--require-all", action="store_true",
                      help="fail when a baseline dump was not run for the candidate")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return cmd_run(args) if args.command == "run" else cmd_compare(args)


if __name__ == "__main__":
    sys.exit(main())
