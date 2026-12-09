"""Measure, from ground-truth symbol files, the corpus facts behind Pakunoda's thresholds.

Read-only. Inputs are dwarf2json / btf2json ISF JSON files and ``System.map`` files
(plain, or a ``boot/System.map-*`` member of a Volatility 2 profile zip). An ISF that
Pakunoda itself produced (``metadata.producer.pakunoda`` present) is refused: it is
not ground truth. Writes ``docs/_tools/measurements.json``, which is tracked, so the
output names only kernel release, architecture and source kind -- never a path.

Usage::

    python docs/_tools/measure_thresholds.py --sources FILE [--output PATH]
    PAKUNODA_MEASURE_SOURCES=FILE python docs/_tools/measure_thresholds.py

FILE lists one path per line (``#`` comments allowed). A directory is scanned,
non-recursively, for ``*.json``, ``System.map*``, ``*.System.map`` and ``*.zip``.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

SCRIPT_VERSION = 1
DEFAULT_OUTPUT = Path(__file__).resolve().parent / "measurements.json"
SOURCES_ENV = "PAKUNODA_MEASURE_SOURCES"

SOURCE_DWARF2JSON = "dwarf2json ISF"
SOURCE_BTF2JSON = "btf2json ISF"
SOURCE_SYSTEM_MAP = "System.map"
#: Lower rank wins when two inputs describe the same (release, arch).
SOURCE_PREFERENCE = {SOURCE_DWARF2JSON: 0, SOURCE_BTF2JSON: 1, SOURCE_SYSTEM_MAP: 2}

TEXT_TYPES = frozenset("TtWw")
X86_64_MARKERS = frozenset({"startup_64", "x86_64_start_kernel", "secondary_startup_64"})
X86_32_MARKERS = frozenset({"startup_32", "i386_start_kernel", "startup_32_smp"})
ARM64_MARKERS = frozenset({"primary_entry", "__primary_switch", "stext", "el1_sync"})
POINTER_SIZE = {"x86_64": 8, "arm64": 8, "x86_32": 4}

BANNER_RELEASE = re.compile(rb"Linux version (\S+)")
RELEASE_TOKEN = re.compile(r"^\d+\.\d+(\.\d+)?")


@dataclass(frozen=True)
class SymbolSource:
    """One ground-truth input reduced to what the measurements need."""

    release: str
    arch: str
    source: str
    symbols: dict[str, int]
    task_struct_size: int | None = None
    symbol_types: dict[str, str] = field(default_factory=dict)
    system_map_sha256: tuple[str, ...] = ()


@dataclass(frozen=True)
class Measurement:
    """A measurement key's unit, description and per-kernel extractor."""

    unit: str
    description: str
    extract: Any  # Callable[[SymbolSource], int | None]


# --------------------------------------------------------------------------- parsing


def parse_system_map(text: str) -> tuple[dict[str, int], dict[str, str]]:
    """Return ``(name -> address, name -> type letter)``; address-0 entries are dropped.

    A name can repeat (a file-local ``t _end`` next to the global ``B _end``): a
    global (upper-case type) entry replaces a local one, otherwise the first wins.
    """
    addresses: dict[str, int] = {}
    types: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or not _is_hex(parts[0]):
            continue
        address, kind, name = int(parts[0], 16), parts[1], parts[2]
        if address and _replaces(types.get(name) if name in addresses else None, kind):
            addresses[name] = address
            types[name] = kind
        types.setdefault(name, kind)
    return addresses, types


def _is_hex(token: str) -> bool:
    return all(c in "0123456789abcdefABCDEF" for c in token) and bool(token)


def _replaces(existing_kind: str | None, kind: str) -> bool:
    """Whether an entry of type *kind* should replace one of *existing_kind*."""
    return existing_kind is None or (existing_kind.islower() and kind.isupper())


def isf_symbols(isf: dict[str, Any]) -> dict[str, int]:
    """Return the ISF's ``name -> address`` map with address-0 symbols filtered out."""
    result: dict[str, int] = {}
    for name, entry in (isf.get("symbols") or {}).items():
        address = entry.get("address") if isinstance(entry, dict) else None
        if isinstance(address, int) and address:
            result[name] = address
    return result


def isf_banner_release(isf: dict[str, Any]) -> str | None:
    """The kernel release named by ``linux_banner``'s base64 ``constant_data``."""
    entry = (isf.get("symbols") or {}).get("linux_banner") or {}
    data = entry.get("constant_data")
    if not data:
        return None
    match = BANNER_RELEASE.search(base64.b64decode(data))
    return match.group(1).decode("ascii", "replace") if match else None


def isf_source_kind(isf: dict[str, Any]) -> str | None:
    """``dwarf2json ISF`` / ``btf2json ISF``; ``None`` for a Pakunoda-produced profile."""
    metadata = isf.get("metadata") or {}
    producer = metadata.get("producer") or {}
    if "pakunoda" in producer:
        return None
    type_kinds = {t.get("kind") for t in (metadata.get("linux") or {}).get("types", [])}
    if producer.get("name") == "btf2json" or "btf" in type_kinds:
        return SOURCE_BTF2JSON
    return SOURCE_DWARF2JSON


def isf_system_map_hashes(isf: dict[str, Any]) -> tuple[str, ...]:
    """sha256 values of every System.map the ISF says it was built from."""
    entries = ((isf.get("metadata") or {}).get("linux") or {}).get("symbols", [])
    return tuple(
        e["hash_value"] for e in entries if e.get("kind") == "system-map" and e.get("hash_value")
    )


def isf_pointer_size(isf: dict[str, Any]) -> int | None:
    """``base_types.pointer.size`` if the ISF declares it."""
    pointer = (isf.get("base_types") or {}).get("pointer") or {}
    size = pointer.get("size")
    return size if isinstance(size, int) else None


def infer_arch(symbols: dict[str, int], pointer_size: int | None = None) -> str:
    """Infer the architecture from symbol names, the address range and pointer size."""
    names = symbols.keys()
    is_32 = pointer_size == 4 or (
        pointer_size is None and bool(symbols) and max(symbols.values()) < 1 << 32
    )
    if is_32:
        return "x86_32" if X86_32_MARKERS & names else "unknown32"
    if X86_64_MARKERS & names:
        return "x86_64"
    if ARM64_MARKERS & names:
        return "arm64"
    return "unknown64"


def release_from_filename(name: str) -> str | None:
    """Best-effort release from a ``System.map-<release>`` or ``<distro>_<release>`` name."""
    if name.startswith("System.map-"):
        return name[len("System.map-") :] or None
    stem = re.sub(r"(\.gt)?(\.isf)?\.(json|System\.map)$", "", name)
    tokens = [t for t in stem.split("_") if RELEASE_TOKEN.match(t)]
    return tokens[-1] if tokens else None


# --------------------------------------------------------------------------- loading


def load_isf(path: Path) -> SymbolSource | None:
    """Reduce one ISF file to a :class:`SymbolSource`; ``None`` if it is not ground truth."""
    with path.open("rb") as handle:
        isf = json.load(handle)
    if not isinstance(isf, dict) or "symbols" not in isf:
        return None
    kind = isf_source_kind(isf)
    if kind is None:
        log(f"skip (Pakunoda-produced, not ground truth): {path}")
        return None
    symbols = isf_symbols(isf)
    release = isf_banner_release(isf) or release_from_filename(path.name) or "unknown"
    task_struct = (isf.get("user_types") or {}).get("task_struct") or {}
    return SymbolSource(
        release=release,
        arch=infer_arch(symbols, isf_pointer_size(isf)),
        source=kind,
        symbols=symbols,
        task_struct_size=task_struct.get("size"),
        system_map_sha256=isf_system_map_hashes(isf),
    )


def system_map_source(raw: bytes, name: str, release_by_hash: dict[str, str]) -> SymbolSource:
    """Build a System.map :class:`SymbolSource`; release via ISF hash, else the name."""
    symbols, types = parse_system_map(raw.decode("ascii", "replace"))
    digest = hashlib.sha256(raw).hexdigest()
    release = release_by_hash.get(digest) or release_from_filename(name) or "unknown"
    return SymbolSource(
        release=release,
        arch=infer_arch(symbols),
        source=SOURCE_SYSTEM_MAP,
        symbols=symbols,
        symbol_types=types,
        system_map_sha256=(digest,),
    )


def system_map_blobs(path: Path) -> Iterator[tuple[bytes, str]]:
    """Yield ``(bytes, member name)`` for a System.map file or each one inside a zip."""
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            for member in sorted(archive.namelist()):
                base = member.rsplit("/", 1)[-1]
                if base.startswith("System.map"):
                    yield archive.read(member), base
        return
    yield path.read_bytes(), path.name


def is_system_map(path: Path) -> bool:
    """Whether *path* names a System.map (or a zip that may hold one)."""
    return (
        path.name.startswith("System.map")
        or path.name.endswith(".System.map")
        or (path.suffix == ".zip")
    )


def expand_sources(entries: Iterable[str]) -> list[Path]:
    """Resolve source-list entries to files; directories are scanned one level deep."""
    files: set[Path] = set()
    for entry in entries:
        path = Path(entry).expanduser()
        if path.is_dir():
            files.update(p for p in path.iterdir() if p.is_file() and _is_candidate(p))
        elif path.is_file():
            files.add(path)
        else:
            log(f"missing source: {path}")
    return sorted(files)


def _is_candidate(path: Path) -> bool:
    return path.suffix == ".json" or is_system_map(path)


def read_source_list(text: str) -> list[str]:
    """Non-blank, non-comment lines of a sources file."""
    lines = (line.strip() for line in text.splitlines())
    return [line for line in lines if line and not line.startswith("#")]


def load_sources(paths: list[Path]) -> list[SymbolSource]:
    """Load ISFs first, so System.map files can take their release from an ISF's hash."""
    isfs = [s for p in paths if not is_system_map(p) for s in [_try_isf(p)] if s]
    release_by_hash = {h: s.release for s in isfs for h in s.system_map_sha256}
    maps = [
        system_map_source(raw, name, release_by_hash)
        for p in paths
        if is_system_map(p)
        for raw, name in system_map_blobs(p)
    ]
    for source in isfs + maps:
        log(
            f"loaded {source.source}: {source.release} {source.arch} "
            f"({len(source.symbols)} symbols)"
        )
    return isfs + maps


def _try_isf(path: Path) -> SymbolSource | None:
    try:
        return load_isf(path)
    except (OSError, ValueError) as error:
        log(f"skip (unreadable ISF: {error}): {path}")
        return None


# --------------------------------------------------------------------------- measures


def difference(src: SymbolSource, later: str, earlier: str) -> int | None:
    """``symbols[later] - symbols[earlier]``, or ``None`` if either is missing/zero."""
    if later in src.symbols and earlier in src.symbols:
        return src.symbols[later] - src.symbols[earlier]
    return None


def distance(src: SymbolSource, a: str, b: str) -> int | None:
    """``|symbols[a] - symbols[b]|``, or ``None`` if either is missing/zero."""
    delta = difference(src, a, b)
    return abs(delta) if delta is not None else None


def banner_to_kallsyms(src: SymbolSource) -> int | None:
    """Max of the banner's distance to ``kallsyms_token_index`` and ``kallsyms_names``."""
    values = [distance(src, n, "linux_banner") for n in ("kallsyms_token_index", "kallsyms_names")]
    present = [v for v in values if v is not None]
    return max(present) if present else None


def sys_call_table_slots(src: SymbolSource) -> int | None:
    """Pointer slots between ``sys_call_table`` and the next higher symbol (upper bound)."""
    start = src.symbols.get("sys_call_table")
    pointer = POINTER_SIZE.get(src.arch)
    if start is None or pointer is None:
        return None
    following = [a for a in src.symbols.values() if a > start]
    return (min(following) - start) // pointer if following else None


def text_symbol_count(src: SymbolSource) -> int | None:
    """Number of ``T/t/W/w`` entries in a System.map."""
    if src.source != SOURCE_SYSTEM_MAP:
        return None
    return sum(1 for kind in src.symbol_types.values() if kind in TEXT_TYPES)


def system_map_symbol_count(src: SymbolSource) -> int | None:
    """Number of distinct names in a System.map."""
    return len(src.symbol_types) if src.source == SOURCE_SYSTEM_MAP else None


def isf_task_struct_size(src: SymbolSource) -> int | None:
    """``sizeof(struct task_struct)`` from an ISF's ``user_types``."""
    return src.task_struct_size if src.source != SOURCE_SYSTEM_MAP else None


BYTES = "bytes"
MEASUREMENTS: dict[str, Measurement] = {
    "task_struct_size": Measurement(
        BYTES, "sizeof(struct task_struct) from ISF user_types", isf_task_struct_size
    ),
    "stext_to_init_task": Measurement(
        BYTES, "init_task - _stext", lambda s: difference(s, "init_task", "_stext")
    ),
    "init_task_to_init_mm": Measurement(
        BYTES, "|init_mm - init_task|", lambda s: distance(s, "init_mm", "init_task")
    ),
    "etext_to_sys_call_table": Measurement(
        BYTES,
        "sys_call_table - _etext (signed)",
        lambda s: difference(s, "sys_call_table", "_etext"),
    ),
    "etext_to_socket_file_ops": Measurement(
        BYTES,
        "socket_file_ops - _etext (signed)",
        lambda s: difference(s, "socket_file_ops", "_etext"),
    ),
    "image_span": Measurement(
        BYTES, "_end - _text (see by_arch)", lambda s: difference(s, "_end", "_text")
    ),
    "banner_to_btf": Measurement(
        BYTES, "|__start_BTF - linux_banner|", lambda s: distance(s, "__start_BTF", "linux_banner")
    ),
    "banner_to_kallsyms": Measurement(
        BYTES,
        "max(|kallsyms_token_index - linux_banner|, |kallsyms_names - linux_banner|)",
        banner_to_kallsyms,
    ),
    "banner_to_kallsyms_token_index": Measurement(
        BYTES,
        "|kallsyms_token_index - linux_banner|",
        lambda s: distance(s, "kallsyms_token_index", "linux_banner"),
    ),
    "banner_to_kallsyms_names": Measurement(
        BYTES,
        "|kallsyms_names - linux_banner|",
        lambda s: distance(s, "kallsyms_names", "linux_banner"),
    ),
    "btf_section_size": Measurement(
        BYTES, "__stop_BTF - __start_BTF", lambda s: difference(s, "__stop_BTF", "__start_BTF")
    ),
    "sys_call_table_slots": Measurement(
        "pointer slots",
        "(next symbol above sys_call_table - sys_call_table) / pointer size; an upper bound,"
        " since adjacency is all a symbol table shows",
        sys_call_table_slots,
    ),
    "text_symbol_count": Measurement(
        "symbols", "T/t/W/w entries in a System.map (System.map only)", text_symbol_count
    ),
    "system_map_symbol_count": Measurement(
        "symbols", "distinct names in a System.map (System.map only)", system_map_symbol_count
    ),
}


# --------------------------------------------------------------------------- aggregation


def preferred_sources(sources: Iterable[SymbolSource]) -> list[SymbolSource]:
    """Stable order: by (release, arch), then ISF before System.map."""
    return sorted(sources, key=lambda s: (s.release, s.arch, SOURCE_PREFERENCE[s.source]))


def collect_samples(sources: Iterable[SymbolSource], measure: Measurement) -> list[dict[str, Any]]:
    """One sample per (release, arch): the most-preferred source that yields a value."""
    samples: dict[tuple[str, str], dict[str, Any]] = {}
    for src in preferred_sources(sources):
        key = (src.release, src.arch)
        value = None if key in samples else measure.extract(src)
        if value is not None:
            samples[key] = {
                "release": src.release,
                "arch": src.arch,
                "source": src.source,
                "value": int(value),
            }
    return [samples[k] for k in sorted(samples)]


def summarise(values: list[int]) -> dict[str, int]:
    """``n``/``min``/``max`` of *values* (``n`` only when empty)."""
    if not values:
        return {"n": 0}
    return {"n": len(values), "min": min(values), "max": max(values)}


def aggregate(sources: list[SymbolSource]) -> dict[str, Any]:
    """Build the full ``measurements.json`` document."""
    measurements: dict[str, Any] = {}
    for key, measure in MEASUREMENTS.items():
        samples = collect_samples(sources, measure)
        arches = sorted({s["arch"] for s in samples})
        measurements[key] = {
            "unit": measure.unit,
            "description": measure.description,
            "samples": samples,
            **summarise([s["value"] for s in samples]),
            "by_arch": {
                a: summarise([s["value"] for s in samples if s["arch"] == a]) for a in arches
            },
        }
    return {
        "schema": 1,
        "script": "measure_thresholds.py",
        "script_version": SCRIPT_VERSION,
        "measurements": measurements,
    }


# --------------------------------------------------------------------------- CLI


def log(message: str) -> None:
    """Progress goes to stderr; it may name local paths, the JSON never does."""
    print(message, file=sys.stderr)


def source_entries(sources_file: str | None) -> list[str]:
    """Entries from ``--sources`` or the ``PAKUNODA_MEASURE_SOURCES`` file."""
    location = sources_file or os.environ.get(SOURCES_ENV)
    if not location:
        raise SystemExit(f"no sources: pass --sources FILE or set {SOURCES_ENV}")
    return read_source_list(Path(location).expanduser().read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sources", help=f"file listing inputs (default: ${SOURCES_ENV})")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    sources = load_sources(expand_sources(source_entries(args.sources)))
    document = aggregate(sources)
    args.output.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    log(f"wrote {args.output} from {len(sources)} sources")
    return 0


if __name__ == "__main__":
    sys.exit(main())
