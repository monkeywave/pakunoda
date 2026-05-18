#!/usr/bin/env python3
"""Pre-compute ground truth data from real memory dumps.

Reads dwarf2json-generated GT ISF files and (optionally) walks the task
list in the corresponding memory dump to produce per-dump JSON files
suitable for research algorithm integration tests.

Output: experiments/ground_truth/data/{vm_name}.gt.json
"""

from __future__ import annotations

import json
import logging
import struct
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Path setup so pakunoda modules are importable when running as a script.
# ---------------------------------------------------------------------------
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT / "src"))

import click

from pakunoda.core.memory_dump import MemoryDump

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Architecture constants for VA -> PA translation
# ---------------------------------------------------------------------------
_DEFAULT_PAGE_OFFSET: dict[str, int] = {
    "x86_64": 0xFFFF_8880_0000_0000,
    "aarch64": 0xFFFF_0000_0000_0000,
}

_POINTER_SIZE: dict[str, int] = {
    "x86_64": 8,
    "aarch64": 8,
}

# Structs we extract field layouts for.
_TARGET_STRUCTS = [
    "task_struct",
    "cred",
    "mm_struct",
    "module",
    "list_head",
    "dentry",
    "inode",
    "file",
]

# Symbols we extract from the ISF.
_TARGET_SYMBOLS = [
    "init_task",
    "modules",
    "linux_banner",
    "init_mm",
]

# Maximum tasks before we assume a corrupted chain.
_MAX_TASK_WALK = 8192


# ---- helpers ---------------------------------------------------------------


def _load_json(path: Path) -> dict:
    with open(path, "r") as fh:
        return json.load(fh)


def _extract_struct_layouts(
    user_types: dict,
    base_types: dict,
) -> dict:
    """Extract offset + size + type for each field of target structs."""
    layouts: dict[str, dict] = {}

    for struct_name in _TARGET_STRUCTS:
        sdef = user_types.get(struct_name)
        if sdef is None:
            continue

        fields_out: dict[str, dict] = {}
        for fname, finfo in sdef.get("fields", {}).items():
            entry: dict[str, object] = {"offset": finfo["offset"]}
            ftype = finfo.get("type", {})
            entry["type_kind"] = ftype.get("kind")
            entry["type_name"] = ftype.get("name", ftype.get("subtype", {}).get("name"))
            # Try to resolve size from base_types if it's a base type.
            if ftype.get("kind") == "base" and ftype.get("name") in base_types:
                entry["size"] = base_types[ftype["name"]]["size"]
            elif ftype.get("kind") == "array":
                count = ftype.get("count", 0)
                sub = ftype.get("subtype", {})
                if sub.get("kind") == "base" and sub.get("name") in base_types:
                    entry["size"] = count * base_types[sub["name"]]["size"]
            elif ftype.get("kind") == "struct" and ftype.get("name") in user_types:
                entry["size"] = user_types[ftype["name"]].get("size")
            elif ftype.get("kind") == "pointer":
                entry["size"] = 8  # 64-bit pointers on all supported archs
            fields_out[fname] = entry

        layouts[struct_name] = {
            "size": sdef.get("size"),
            "fields": fields_out,
        }

    return layouts


def _extract_symbols(symbols: dict) -> dict[str, int]:
    """Extract key symbol virtual addresses."""
    out: dict[str, int] = {}
    for name in _TARGET_SYMBOLS:
        sym = symbols.get(name)
        if sym is not None:
            out[name] = sym["address"]
    # Also grab page_offset_base if present (x86_64 KASLR).
    pob = symbols.get("page_offset_base")
    if pob is not None:
        out["page_offset_base"] = pob["address"]
    return out


def _parse_ps_at_dump(path: Path) -> int | None:
    """Count lines in ps_at_dump.txt (minus header)."""
    if not path.exists():
        return None
    lines = path.read_text().strip().splitlines()
    # First line is the header (UID PID PPID ...).
    if len(lines) <= 1:
        return None
    return len(lines) - 1


def _va_to_pa(va: int, page_offset: int) -> int:
    """Translate kernel virtual address to physical address via direct mapping."""
    return va - page_offset


def _walk_task_list(
    dump: MemoryDump,
    init_task_va: int,
    tasks_offset: int,
    pid_offset: int,
    comm_offset: int,
    page_offset: int,
    pointer_size: int,
) -> list[dict]:
    """Walk the circular task list starting from init_task.

    Returns a list of dicts with phys_addr, pid, and comm for each
    reachable task_struct.
    """
    endian = "<"  # all current targets are little-endian
    fmt = f"{endian}Q" if pointer_size == 8 else f"{endian}I"

    init_task_pa = _va_to_pa(init_task_va, page_offset)

    tasks: list[dict] = []
    visited: set[int] = set()

    # init_task.tasks is a list_head at init_task + tasks_offset.
    # list_head.next is at offset 0 within the list_head.
    current_task_pa = init_task_pa

    for _ in range(_MAX_TASK_WALK):
        if current_task_pa in visited:
            break
        visited.add(current_task_pa)

        try:
            # Read pid (u32).
            pid_bytes = dump.read(current_task_pa + pid_offset, 4)
            pid = struct.unpack(f"{endian}i", pid_bytes)[0]

            # Read comm (char[16]).
            comm_bytes = dump.read(current_task_pa + comm_offset, 16)
            comm = comm_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace")

            tasks.append({
                "phys_addr": current_task_pa,
                "pid": pid,
                "comm": comm,
            })
        except Exception as exc:
            logger.warning(
                "Failed to read task at PA %#x: %s", current_task_pa, exc,
            )
            break

        # Follow tasks.next pointer.
        try:
            next_ptr_pa = current_task_pa + tasks_offset
            next_va_bytes = dump.read(next_ptr_pa, pointer_size)
            next_tasks_va = struct.unpack(fmt, next_va_bytes)[0]
        except Exception as exc:
            logger.warning(
                "Failed to read tasks.next at PA %#x: %s", next_ptr_pa, exc,
            )
            break

        # next_tasks_va points to the *tasks* member of the next task_struct,
        # so subtract tasks_offset to get the task_struct base VA.
        next_task_va = next_tasks_va - tasks_offset

        # Check for circular completion.
        if next_task_va == init_task_va:
            break

        next_task_pa = _va_to_pa(next_task_va, page_offset)
        if next_task_pa < 0 or next_task_pa > 0xFFFF_FFFF_FFFF:
            logger.warning(
                "Task walk: implausible PA %#x from VA %#x, stopping.",
                next_task_pa, next_task_va,
            )
            break

        current_task_pa = next_task_pa

    return tasks


def _resolve_page_offset(
    symbols: dict,
    architecture: str,
    dump: MemoryDump | None,
) -> int:
    """Determine the page_offset_base value.

    For x86_64 with KASLR, the ISF may contain a page_offset_base symbol
    whose *address* is the VA of the variable holding the offset. We'd need
    to read its value from the dump.  As a pragmatic fallback, use the
    well-known default.
    """
    # For aarch64, page_offset_base is typically fixed.
    default = _DEFAULT_PAGE_OFFSET.get(architecture, _DEFAULT_PAGE_OFFSET["x86_64"])
    return default


def _find_dump_file(dumps_dir: Path, vm_name: str) -> Path | None:
    """Find the memory dump file for a given vm_name."""
    for ext in (".lime", ".raw", ".elf"):
        candidate = dumps_dir / f"{vm_name}{ext}"
        if candidate.exists():
            return candidate
    # Also check with _lime suffix in filename.
    for p in dumps_dir.glob(f"{vm_name}*"):
        if p.suffix in (".lime", ".raw", ".elf") and ".meta" not in p.name:
            return p
    return None


def _process_one_dump(
    gt_isf_path: Path,
    dumps_dir: Path,
    output_dir: Path,
) -> Path | None:
    """Process a single dump and write its ground truth JSON.

    Returns the output path on success, None on failure.
    """
    stem = gt_isf_path.name.removesuffix(".gt.isf.json")
    logger.info("Processing %s ...", stem)

    # Load GT ISF.
    gt_isf = _load_json(gt_isf_path)
    user_types = gt_isf.get("user_types", {})
    base_types = gt_isf.get("base_types", {})
    symbols_raw = gt_isf.get("symbols", {})
    metadata = gt_isf.get("metadata", {})

    # Load meta.json for kernel/arch info.
    meta_path = dumps_dir / f"{stem}.meta.json"
    if meta_path.exists():
        meta = _load_json(meta_path)
        vm_name = meta.get("vm_name", stem)
        kernel_version = meta.get("kernel_version", "unknown")
        architecture = meta.get("architecture", "x86_64")
    else:
        vm_name = stem
        kernel_version = metadata.get("linux", {}).get("version", "unknown")
        # Guess arch from ISF metadata.
        arch_str = metadata.get("producer", {}).get("name", "")
        architecture = "aarch64" if "aarch64" in arch_str or "arm64" in arch_str else "x86_64"

    # 1. Struct layouts.
    struct_layouts = _extract_struct_layouts(user_types, base_types)

    # 2. Symbols.
    sym_addrs = _extract_symbols(symbols_raw)

    # 3. Process count from ps_at_dump.txt.
    ps_path = dumps_dir / f"{stem}.ps_at_dump.txt"
    expected_process_count = _parse_ps_at_dump(ps_path)

    # 4. Task list walk (optional, requires dump file).
    task_instances: list[dict] = []
    walk_error: str | None = None
    dump_path = _find_dump_file(dumps_dir, stem)

    if dump_path is not None and "init_task" in sym_addrs:
        ts_layout = struct_layouts.get("task_struct", {})
        ts_fields = ts_layout.get("fields", {})
        tasks_field = ts_fields.get("tasks")
        pid_field = ts_fields.get("pid")
        comm_field = ts_fields.get("comm")

        if tasks_field and pid_field and comm_field:
            page_offset = _resolve_page_offset(
                sym_addrs, architecture, None,
            )
            ptr_size = _POINTER_SIZE.get(architecture, 8)

            try:
                with MemoryDump(dump_path) as dump:
                    task_instances = _walk_task_list(
                        dump=dump,
                        init_task_va=sym_addrs["init_task"],
                        tasks_offset=tasks_field["offset"],
                        pid_offset=pid_field["offset"],
                        comm_offset=comm_field["offset"],
                        page_offset=page_offset,
                        pointer_size=ptr_size,
                    )
                logger.info(
                    "  Task walk found %d tasks for %s", len(task_instances), vm_name,
                )
            except Exception as exc:
                walk_error = str(exc)
                logger.warning("  Task walk failed for %s: %s", vm_name, exc)
        else:
            walk_error = "Missing tasks/pid/comm field layout in GT ISF"
            logger.warning("  %s", walk_error)
    elif dump_path is None:
        walk_error = "Dump file not found"
        logger.info("  No dump file found for %s, skipping task walk.", vm_name)
    else:
        walk_error = "init_task symbol not in GT ISF"
        logger.info("  No init_task symbol for %s, skipping task walk.", vm_name)

    # 5. Assemble output.
    result = {
        "vm_name": vm_name,
        "kernel_version": kernel_version,
        "architecture": architecture,
        "struct_layouts": struct_layouts,
        "symbols": {k: hex(v) for k, v in sym_addrs.items()},
        "expected_process_count": expected_process_count,
        "task_instances": task_instances,
    }
    if walk_error:
        result["task_walk_error"] = walk_error

    output_dir.mkdir(parents=True, exist_ok=True)
    out_path = output_dir / f"{vm_name}.gt.json"
    with open(out_path, "w") as fh:
        json.dump(result, fh, indent=2)
    logger.info("  Wrote %s", out_path)
    return out_path


# ---- CLI -------------------------------------------------------------------


@click.command()
@click.option(
    "--dumps-dir",
    type=click.Path(exists=True, path_type=Path),
    default=_PROJECT_ROOT / "experiments" / "dumps" / "acquired",
    show_default=True,
    help="Directory containing dump files, meta.json, and .gt.isf.json files.",
)
@click.option(
    "--output-dir",
    type=click.Path(path_type=Path),
    default=_PROJECT_ROOT / "experiments" / "ground_truth" / "data",
    show_default=True,
    help="Output directory for ground truth JSON files.",
)
@click.option(
    "--single",
    type=str,
    default=None,
    help="Process only this vm_name (stem without .gt.isf.json).",
)
@click.option(
    "-v", "--verbose",
    is_flag=True,
    default=False,
    help="Enable debug logging.",
)
def main(
    dumps_dir: Path,
    output_dir: Path,
    single: str | None,
    verbose: bool,
) -> None:
    """Extract ground truth data from real memory dumps.

    Reads dwarf2json-generated GT ISF files and optionally walks the
    task list in the corresponding dump to produce per-dump JSON files
    for use by research algorithm integration tests.
    """
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(levelname)-7s %(message)s",
    )

    gt_isf_files = sorted(dumps_dir.glob("*.gt.isf.json"))
    if not gt_isf_files:
        logger.error("No .gt.isf.json files found in %s", dumps_dir)
        raise SystemExit(1)

    if single:
        gt_isf_files = [
            p for p in gt_isf_files
            if p.name.removesuffix(".gt.isf.json") == single
        ]
        if not gt_isf_files:
            logger.error("No GT ISF found for vm_name=%s", single)
            raise SystemExit(1)

    logger.info(
        "Found %d GT ISF file(s) in %s", len(gt_isf_files), dumps_dir,
    )

    success = 0
    for gt_path in gt_isf_files:
        try:
            result = _process_one_dump(gt_path, dumps_dir, output_dir)
            if result is not None:
                success += 1
        except Exception:
            logger.exception(
                "Failed to process %s", gt_path.name,
            )

    logger.info("Done: %d/%d succeeded.", success, len(gt_isf_files))


if __name__ == "__main__":
    main()
