"""Mine the accessor model: label code-derived field accesses with BTF across the corpus.

For every BTF-carrying corpus dump this decodes a fixed list of kernel
functions out of the dump's own text (`image_field_bodies`), turns each body
into the solver's observations (`observed_from`, so miner and solver see the
same thing) and names every observation with the dump's own BTF: the base's
container struct, the member covering the displacement, the sub-offset into
it and the member's byte extent. One cache file per dump holds the labels;
the bundled model and the report are aggregated from the caches alone, so a
leave-one-kernel-out re-aggregation never re-reads a dump.

Usage::

    env/bin/python experiments/mine_accessor_model.py [--only ID]... [--exclude ID]...
        [--limit N] [--rerun] [--no-mine] [--cache-dir PATH] [--out PATH] [--report PATH]

Outputs: ``experiments/accessor_model/cache/<id>.observations.json`` (gitignored),
``src/pakunoda/vendor/accessor_model.json.gz`` and ``experiments/accessor_model/report.md``;
``--cache-dir``, ``--out`` and ``--report`` redirect each (a scratch run must never
overwrite the caches a leave-one-kernel-out evaluation reads).

The image delta is anchored on a (kallsyms table, banner hit) pair, never on the
first hit that merely places a ``swapper`` string: a dump can hold a stale,
never-booted kernel copy (Fedora 40: zeroed text, intact data) or two builds
(Arch 6.19: the scanner's table belongs to the build that did not run). See
`image_reads`.
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
import sys
import time
import traceback
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from pakunoda.arch.registry import get_arch  # noqa: E402
from pakunoda.config import PakunodaConfig  # noqa: E402
from pakunoda.core.memory_dump import MemoryDump  # noqa: E402
from pakunoda.init_task import (  # noqa: E402
    _table_pointer_size,
    btf_func_param_structs,
    btf_member_at_offset,
    btf_member_offset,
    btf_named_container,
    btf_pointee_struct,
)
from pakunoda.parsers.btf.parser import BTFParser, BTFTypeTable  # noqa: E402
from pakunoda.profile_probe import max_physical_address  # noqa: E402
from pakunoda.recovery.accessor_model import (  # noqa: E402
    MODEL_SCHEMA_VERSION,
    load_accessor_model,
)
from pakunoda.recovery.layout.accessor_align import Observed, observed_from  # noqa: E402
from pakunoda.recovery.layout.bodies import image_field_bodies  # noqa: E402
from pakunoda.recovery.layout.reads import image_reads_for  # noqa: E402
from pakunoda.recovery.layout.rules import INSTANCE_STRUCTS  # noqa: E402
from pakunoda.recovery.timekeeping import btf_type_size  # noqa: E402
from pakunoda.scanners.base import ScanRegion  # noqa: E402
from pakunoda.scanners.btf_scanner import BTFScanner  # noqa: E402
from pakunoda.scanners.kallsyms_scanner import KallsymsScanner  # noqa: E402

CORPUS = REPO_ROOT.parent / "pakunoda_spielwiese" / "dumps"
OUT_DIR = REPO_ROOT / "experiments" / "accessor_model"
CACHE_DIR = OUT_DIR / "cache"
REPORT_PATH = OUT_DIR / "report.md"
MODEL_PATH = REPO_ROOT / "src" / "pakunoda" / "vendor" / "accessor_model.json.gz"
MODEL_SIZE_LIMIT = 200 * 1024
ABSENT_PREFIX = "not in kallsyms"
#: Least labels per decoded candidate for a dump's labels to enter the model.
#: Measured 2026-10-19: every dump with sound text reads yields >= 6.2; the two
#: whose kallsyms text addresses land mid-instruction or on zero pages (Fedora 40
#: x86_64, Arch 6.19) yield 0.05 and 0.53. The entry-preamble share was tried
#: first and does not separate them (Debian 13, verified against GT, scores 0.41;
#: the custom 6.1.128 build scores 0.00), so it is reported, never gated on.
MIN_LABEL_YIELD = 2.0
INIT_TASK_WINDOW = 16 * 1024
#: The comms an ``init_task`` may hold, preferred first: ``swapper/0`` once
#: booted, bare ``swapper`` only on kernels that never rename it (2.6.26) -- or
#: on a stale, never-booted image copy (Fedora 40), hence the order.
INIT_TASK_COMMS = (b"swapper/0\x00", b"swapper\x00")
TEXT_PROBE_BYTES = 64
#: Bytes a probe must decode before any decode error: about eight instructions.
MIN_PROBE_DECODE = 24
IMAGE_START_SYMBOLS = ("_stext", "_text")
TEXT_PROBE_FUNCTIONS = ("__set_task_comm", "get_task_mm", "do_exit")
#: Of `TEXT_PROBE_FUNCTIONS`, how many must read as code. The image start must
#: too: measured 2026-10-19 on Arch 6.19, the stale build's table read through the
#: running build's delta lands every function mid-body, and all three still decode
#: 62-64 bytes cleanly -- only its zeroed ``_stext`` gives it away.
MIN_SOUND_FUNCTIONS = 2
_DECODE_ERROR_AT = re.compile(r"at offset 0x([0-9a-f]+)")
_BANNER_RELEASE = re.compile(rb"Linux version (\S+)")

CANDIDATE_FUNCTIONS = (
    "__set_task_comm", "__get_task_comm", "tracing_record_taskinfo",
    "trace_event_raw_event_sched_switch", "trace_event_raw_event_sched_wakeup",
    "trace_event_raw_event_sched_process_fork", "trace_event_raw_event_sched_process_exit",
    "release_task", "do_notify_parent", "copy_process", "__ptrace_link", "__ptrace_unlink",
    "ptrace_attach", "get_task_mm", "exit_mm", "mm_access", "commit_creds", "override_creds",
    "revert_creds", "copy_creds", "exit_files", "exit_fs", "unshare_fs",
    "exit_task_namespaces", "switch_task_namespaces", "send_sigqueue", "complete_signal",
    "do_send_sig_info", "wait_task_inactive", "kthread_bind_mask", "__kthread_parkme",
    "attach_pid", "detach_pid", "change_pid", "free_task", "release_task_stack", "__mmdrop",
    "mm_init", "exit_mmap", "ksys_brk", "setup_arg_pages", "prctl_set_mm_map", "find_vma",
    "vma_link", "show_state_filter", "mm_update_next_owner", "do_exit", "exit_notify",
    "__exit_signal", "task_state_to_char", "get_task_state", "pid_task", "pid_nr_ns",
    "__task_pid_nr_ns", "task_tgid_nr_ns", "find_task_by_pid_ns", "__send_signal_locked",
    "__send_signal", "send_signal_locked", "zap_other_threads", "de_thread", "exec_mmap",
    "begin_new_exec", "do_group_exit", "wait_consider_task", "do_wait",
    "ptrace_check_attach", "ptrace_may_access", "proc_pid_status", "proc_pid_cmdline_read",
    "task_mem", "get_mm_counter", "mmput", "mmget_not_zero", "vm_area_dup", "remove_vma",
    "exit_sem", "exit_shm", "exit_itimers", "sched_fork", "wake_up_new_task", "init_idle",
    "set_task_comm",
)

CONTRACT_MEMBERS = (
    *(f"task_struct.{m}" for m in (
        "tasks", "comm", "pid", "tgid", "thread_pid", "real_parent", "parent",
        "group_leader", "mm", "active_mm", "flags", "__state", "exit_state", "ptrace",
        "ptraced", "ptrace_entry", "signal", "sighand", "nsproxy", "files", "fs",
        "real_cred", "cred", "thread_node", "thread_group",
    )),
    *(f"cred.{m}" for m in ("uid", "gid", "euid", "egid")),
    *(f"mm_struct.{m}" for m in ("pgd", "mmap", "mm_mt", "start_brk", "brk", "start_stack")),
)

_ARG = re.compile(r"^arg(\d+)$")
_DEREF = re.compile(r"^deref\((arg\d+|current)\+0x([0-9a-f]+)\)$")
_STATIC = re.compile(r"^static\((\w+)\)$")


class DumpSkippedError(Exception):
    """A dump that cannot be mined, for a reason the report names."""


# --------------------------------------------------------------------------- inputs


def corpus_entries(args: argparse.Namespace) -> list[dict[str, Any]]:
    """BTF-carrying corpus metadata, filtered by --only / --exclude / --limit."""
    entries = []
    for path in sorted(CORPUS.glob("*/metadata.json")):
        meta = json.loads(path.read_text())
        if not meta.get("features", {}).get("btf"):
            continue
        if args.only and meta["id"] not in args.only or meta["id"] in args.exclude:
            continue
        entries.append(meta)
    return entries[: args.limit] if args.limit else entries


def banner_hits(dump: MemoryDump) -> list[int]:
    """Physical offsets of every digit-qualified ``Linux version`` string."""
    region = [ScanRegion(start=0, end=max_physical_address(dump), alignment=1,
                         description="banner")]
    hits = dump.scan_pattern(b"Linux version ", region, max_results=64)
    return [p for p in hits if re.match(rb"[0-9]\.[0-9]", dump.read(p + 14, 4))]


def scan_symbols(dump: MemoryDump, arch: Any, cfg: Any, hits: list[int],
                 release: str) -> list[Any]:
    """The runtime-frame kallsyms tables found with the banner hints, most confident first."""
    results = KallsymsScanner(banner_phys_hints=hits, kernel_version=release).scan(
        dump, arch, cfg)
    if not results:
        raise DumpSkippedError("kallsyms: no table")
    ranked = sorted(results, key=lambda r: r.confidence, reverse=True)
    runtime = [r for r in ranked if r.metadata.get("base_frame") == "runtime"]
    if not runtime:
        frame = ranked[0].metadata.get("base_frame")
        raise DumpSkippedError(f"kallsyms: base_frame {frame!r}, not runtime")
    return runtime


def best_btf_table(dump: MemoryDump, arch: Any, cfg: Any, hits: list[int]) -> BTFTypeTable:
    """The parsed BTF candidate with the most named structs (the vmlinux blob)."""
    best: tuple[int, BTFTypeTable] | None = None
    for result in BTFScanner(banner_phys_hints=hits).scan(dump, arch, cfg):
        if result.data is None:
            continue
        try:
            table = BTFParser().parse(result.data)
        except Exception:  # noqa: BLE001 -- a damaged candidate is just not the vmlinux blob
            continue
        named = len(table.structs)
        if named and (best is None or named > best[0]):
            best = (named, table)
    if best is None:
        raise DumpSkippedError("btf: no candidate parses with named structs")
    return best[1]


def candidate_tables(first: list[Any], rescan: Callable[[list[int]], list[Any]],
                     hits: list[int]) -> Iterator[tuple[str, Any]]:
    """``(hints, table)``: the all-hints tables, then each new table a single-hit hint finds.

    Lazy, so the re-scans run only when no earlier table anchors. A dump holding
    two builds (Arch 6.19) gives the stale build's table for every hint set that
    includes its banner; hinting one running-build banner alone finds the other.
    """
    seen = {r.offset for r in first}
    yield from (("all", r) for r in first)
    for hit in hits:
        try:
            found = rescan([hit])
        except DumpSkippedError:
            continue
        for result in (r for r in found if r.offset not in seen):
            seen.add(result.offset)
            yield f"{hit:#x}", result


def init_task_comm(dump: MemoryDump, syms: dict[str, int], phys: int,
                   comm_offset: int | None) -> bytes | None:
    """The `INIT_TASK_COMMS` entry the ``init_task`` that banner hit *phys* places holds.

    With BTF's ``task_struct.comm`` offset the comm must sit exactly there, so a
    wrong table cannot pass on a ``swapper/0`` met elsewhere in the window;
    without it, anywhere in the window.
    """
    try:
        window = dump.read(syms["init_task"] - (syms["linux_banner"] - phys), INIT_TASK_WINDOW)
    except Exception:  # noqa: BLE001 -- an unmapped candidate is just the wrong hit
        return None
    for comm in INIT_TASK_COMMS:
        if window.startswith(comm, comm_offset) if comm_offset is not None else comm in window:
            return comm
    return None


def ranked_hits(dump: MemoryDump, syms: dict[str, int], hits: list[int],
                comm_offset: int | None) -> list[tuple[int, str]]:
    """``(phys, comm)`` of hits placing a ``swapper/0`` init_task; bare ``swapper`` if none do."""
    placed = [(p, c) for p in hits if (c := init_task_comm(dump, syms, p, comm_offset))]
    booted = [(p, c) for p, c in placed if c == INIT_TASK_COMMS[0]]
    return [(p, c.rstrip(b"\x00").decode()) for p, c in booted or placed]


def decoded_extent(decoded: Any, size: int) -> int:
    """Bytes decoded before a decode error: *size* unless the stop reason names an offset."""
    if decoded.complete:
        return size
    match = _DECODE_ERROR_AT.search(decoded.stop_reason)
    return int(match.group(1), 16) if match else size


def text_probe(dump: MemoryDump, arch: Any, syms: dict[str, int], delta: int,
               name: str) -> dict[str, Any]:
    """One self-test probe: do the bytes at *name*, read through *delta*, decode as code?"""
    try:
        code = dump.read(syms[name] - delta, TEXT_PROBE_BYTES)
    except Exception:  # noqa: BLE001 -- an unreadable probe is simply unsound
        return {"name": name, "sound": False, "why": "unreadable"}
    if not code.strip(b"\x00"):
        return {"name": name, "sound": False, "why": "all zero"}
    decoded = arch.sweep_data_references(code, syms[name])
    sound = decoded.complete or decoded_extent(decoded, len(code)) >= MIN_PROBE_DECODE
    return {"name": name, "sound": sound, "why": decoded.stop_reason,
            "preamble": arch.entry_preamble_end(code), "head": code[:12].hex()}


def text_self_test(dump: MemoryDump, arch: Any, syms: dict[str, int],
                   delta: int) -> dict[str, Any]:
    """Whether *delta* reads code: the image start and `MIN_SOUND_FUNCTIONS` named functions."""
    start = next((n for n in IMAGE_START_SYMBOLS if n in syms), None)
    image_start = (text_probe(dump, arch, syms, delta, start) if start
                   else {"name": None, "sound": False, "why": "no _stext/_text in kallsyms"})
    functions = [text_probe(dump, arch, syms, delta, n) for n in TEXT_PROBE_FUNCTIONS if n in syms]
    sound = sum(p["sound"] for p in functions)
    return {"passed": image_start["sound"] and sound >= MIN_SOUND_FUNCTIONS,
            "image_start": image_start, "functions": functions}


def anchor_on_table(dump: MemoryDump, arch: Any, syms: dict[str, int], hits: list[int],
                    comm_offset: int | None) -> tuple[Any, dict[str, Any]]:
    """Reads from the first ranked hit passing the text self-test and `image_reads_for`."""
    rejected: list[dict[str, Any]] = []
    for phys, comm in ranked_hits(dump, syms, hits, comm_offset):
        delta = syms["linux_banner"] - phys
        test = text_self_test(dump, arch, syms, delta)
        reads = image_reads_for(dump, arch, syms, syms["init_task"] - delta)[0] \
            if test["passed"] else None
        choice = {"hit_phys": f"{phys:#x}", "comm": comm, "text_self_test": test}
        if reads is not None:
            return reads, {**choice, "hits_rejected": rejected}
        rejected.append({**choice, "why": "image_reads_for" if test["passed"] else "text"})
    return None, {"hits_rejected": rejected}


def image_reads(dump: MemoryDump, arch: Any, tables: Iterator[tuple[str, Any]],
                hits: list[int], comm_offset: int | None,
                ) -> tuple[Any, dict[str, int], dict[str, Any]]:
    """Tier A reads, symbols and the ``delta_choice`` of the first pair that validates.

    A pair is a kallsyms table and a banner hit whose delta places a swapper
    ``init_task`` (`ranked_hits`) and reads code at the image start and named
    functions (`text_self_test`) before `image_reads_for` self-tests it.
    """
    tried: list[dict[str, Any]] = []
    for hints, result in tables:
        syms = dict(result.metadata["symbols"])
        table = {"table_phys": f"{result.offset:#x}", "table_hints": hints}
        if "linux_banner" not in syms or "init_task" not in syms:
            tried.append({**table, "why": "kallsyms: no linux_banner/init_task"})
            continue
        reads, choice = anchor_on_table(dump, arch, syms, hits, comm_offset)
        if reads is not None:
            return reads, syms, {**table, **choice, "comm_offset": comm_offset,
                                 "tables_rejected": tried}
        tried.append({**table, **choice})
    raise DumpSkippedError(f"delta: no (kallsyms table, banner hit) pair validates "
                           f"({len(tried)} tables tried)")


def banner_release(dump: MemoryDump, phys: int) -> str | None:
    """The release string of the banner at *phys*."""
    match = _BANNER_RELEASE.match(dump.read(phys, 128))
    return match.group(1).decode(errors="replace") if match else None


# --------------------------------------------------------------------------- labelling


def member_width(table: BTFTypeTable, type_id: int, pointer_size: int) -> int:
    """Byte extent of a member of type *type_id* (arrays: element size times count)."""
    return max(btf_type_size(table, type_id, pointer_size), 1)


def deref_container(table: BTFTypeTable, fname: str, parent: str, disp: int) -> str | None:
    """The struct a pointer loaded from ``[parent + disp]`` points to, if BTF says."""
    container_name = base_container(table, fname, parent)
    container = container_name and btf_named_container(table, container_name)
    if not container:
        return None
    found = btf_member_at_offset(table, container, disp)
    if found is None or found[1] != 0:
        return None
    return btf_pointee_struct(table, found[2])


def base_container(table: BTFTypeTable, fname: str, base: str) -> str | None:
    """The struct a symbolic base points at, or None when BTF cannot say."""
    if base == "current":
        return "task_struct"
    if match := _ARG.match(base):
        params = btf_func_param_structs(table, fname) or ()
        index = int(match.group(1))
        return params[index] if index < len(params) else None
    if match := _DEREF.match(base):
        return deref_container(table, fname, match.group(1), int(match.group(2), 16))
    if match := _STATIC.match(base):
        return INSTANCE_STRUCTS.get(match.group(1))
    return None


def label_observation(table: BTFTypeTable, fname: str, obs: Observed,
                      pointer_size: int) -> dict[str, Any] | None:
    """The model label for one observation, or None when it cannot be named."""
    struct = base_container(table, fname, obs.base) if obs.disp >= 0 else None
    container = struct and btf_named_container(table, struct)
    if not container:
        return None
    found = btf_member_at_offset(table, container, obs.disp, pointer_size=pointer_size)
    if found is None:
        return None
    member, sub, type_id = found
    return {
        "base": obs.base, "struct": struct, "member": member, "sub": sub,
        "mwidth": member_width(table, type_id, pointer_size),
        "width": obs.width, "kind": obs.kind, "disp": obs.disp,
    }


def mine_function(bodies: Any, table: BTFTypeTable, statics: dict[str, int],
                  name: str) -> dict[str, Any]:
    """One function's cache row: labels in instruction order, or the refusal."""
    decoded = bodies.by_name(name)
    if decoded is None:
        return {"status": "refused", "reason": bodies.refusal(name), "labels": [],
                "unlabelled": 0}
    pointer_size = _table_pointer_size(table)
    observed = observed_from(decoded, statics)
    labels = [lab for obs in observed
              if (lab := label_observation(table, name, obs, pointer_size))]
    return {"status": "labelled", "reason": None, "labels": labels,
            "unlabelled": len(observed) - len(labels)}


# --------------------------------------------------------------------------- per dump


def timed(timings: dict[str, float], key: str, fn: Any, *args: Any) -> Any:
    """Call ``fn(*args)`` and record its wall time under *key*."""
    start = time.monotonic()
    try:
        return fn(*args)
    finally:
        timings[key] = round(time.monotonic() - start, 2)


def mine_dump(meta: dict[str, Any]) -> dict[str, Any]:
    """Open one dump, find its inputs and label every candidate function."""
    arch_name, release = meta["architecture"], meta["kernel"]["release"]
    arch, cfg = get_arch(arch_name), PakunodaConfig(arch=arch_name)
    timings: dict[str, float] = {}
    with MemoryDump(CORPUS / meta["id"] / meta["dump"]["filename"]) as dump:
        hits = timed(timings, "banner", banner_hits, dump)
        first = timed(timings, "kallsyms", scan_symbols, dump, arch, cfg, hits, release)
        table = timed(timings, "btf", best_btf_table, dump, arch, cfg, hits)
        tables = candidate_tables(
            first, lambda hints: scan_symbols(dump, arch, cfg, hints, release), hits)
        comm_offset = btf_member_offset(table, "task_struct", "comm")
        reads, syms, choice = timed(timings, "delta", image_reads, dump, arch, tables, hits,
                                    comm_offset)
        functions, text_check = label_functions(reads, arch, syms, table, timings)
        detected = banner_release(dump, int(choice["hit_phys"], 16))
    return {"id": meta["id"], "arch": arch_name, "release": detected or release,
            "release_registry": release, "release_detected": detected,
            "delta_choice": choice, "functions": functions, "timings": timings,
            "text_check": text_check}


def label_functions(reads: Any, arch: Any, syms: dict[str, int], table: BTFTypeTable,
                    timings: dict[str, float]) -> tuple[dict[str, Any], dict[str, int]]:
    """Every candidate's cache row, and the entry-preamble census over them."""
    bodies = image_field_bodies(reads, arch, syms)
    if bodies is None:
        raise DumpSkippedError("bodies: kallsyms bounds no kernel text")
    statics = {s: syms[s] for s in INSTANCE_STRUCTS if s in syms}
    functions = timed(timings, "decode", lambda: {
        name: mine_function(bodies, table, statics, name) for name in CANDIDATE_FUNCTIONS})
    return functions, entry_preamble_census(reads, arch, syms, functions)


def entry_preamble_census(reads: Any, arch: Any, syms: dict[str, int],
                          functions: dict[str, dict[str, Any]]) -> dict[str, int]:
    """How many decoded candidates start with a preamble the arch recognises.

    A kallsyms table whose text addresses are off reads bodies from the
    middle of other code; their starts then rarely carry the ftrace slot or
    branch-target hint real entries usually have. Informational only: the
    share does not separate sound from unsound text (see `MIN_LABEL_YIELD`).
    """
    decoded = [name for name, row in functions.items() if row["status"] == "labelled"]
    recognised = 0
    for name in decoded:
        try:
            recognised += arch.entry_preamble_end(reads.raw(syms[name], 32)) > 0
        except Exception:  # noqa: BLE001 -- an unreadable start is simply not recognised
            continue
    return {"decoded": len(decoded), "with_preamble": recognised}


def cache_path(dump_id: str, cache_dir: Path = CACHE_DIR) -> Path:
    return cache_dir / f"{dump_id}.observations.json"


def mined_or_cached(meta: dict[str, Any], rerun: bool, log: list[str],
                    cache_dir: Path = CACHE_DIR) -> None:
    """Mine *meta* into its cache unless a cache exists; skips are cached, crashes are not."""
    path = cache_path(meta["id"], cache_dir)
    if path.is_file() and not rerun:
        return
    start = time.monotonic()
    try:
        row = mine_dump(meta)
    except DumpSkippedError as skip:
        row = {"id": meta["id"], "arch": meta["architecture"],
               "release": meta["kernel"]["release"], "skipped": str(skip)}
    except Exception as exc:  # noqa: BLE001 -- one bad dump never stops the batch
        log.append(f"{meta['id']}: EXCEPTION {exc!r}\n{traceback.format_exc()}")
        print(f"[{meta['id']}] EXCEPTION {exc!r}", flush=True)
        return
    path.write_text(json.dumps(row, indent=1, sort_keys=True))
    print(f"[{meta['id']}] {row.get('skipped', 'mined')} in "
          f"{time.monotonic() - start:.1f}s", flush=True)


# --------------------------------------------------------------------------- model


def load_caches(entries: list[dict[str, Any]],
                cache_dir: Path = CACHE_DIR) -> list[dict[str, Any]]:
    """Every cache file present for *entries*, in entry order."""
    paths = (cache_path(m["id"], cache_dir) for m in entries)
    return [json.loads(path.read_text()) for path in paths if path.is_file()]


def text_share(cache: dict[str, Any]) -> float:
    """The cache's recognised-preamble share (informational); 0.0 when not measured."""
    check = cache.get("text_check")
    return check["with_preamble"] / check["decoded"] if check and check["decoded"] else 0.0


def label_yield(cache: dict[str, Any]) -> float:
    """Labels per decoded candidate function: the dump's text-sanity witness."""
    rows = [r for r in cache["functions"].values() if r["status"] == "labelled"]
    return sum(len(r["labels"]) for r in rows) / len(rows) if rows else 0.0


def usable(cache: dict[str, Any]) -> bool:
    """Mined, and its label yield says its text reads are sound."""
    return "functions" in cache and label_yield(cache) >= MIN_LABEL_YIELD


def function_rows(caches: list[dict[str, Any]], arch: str) -> dict[str, dict[str, Any]]:
    """Model rows for one arch: distinct non-empty label sequences and absent releases."""
    variants: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    absent: dict[str, set[str]] = defaultdict(set)
    for cache in (c for c in caches if c["arch"] == arch and "functions" in c):
        for name, row in cache["functions"].items():
            if row["labels"]:
                key = json.dumps(row["labels"], sort_keys=True)
                variants[name][key].add(cache["release"])
            elif (row["reason"] or "").startswith(ABSENT_PREFIX):
                absent[name].add(cache["release"])
    return {
        name: {"variants": [{"releases": sorted(rels), "labels": json.loads(key)}
                            for key, rels in sorted(by_key.items(), key=lambda kv: sorted(kv[1]))],
               "absent": sorted(absent[name])}
        for name, by_key in sorted(variants.items())
    }


def build_model(caches: list[dict[str, Any]]) -> dict[str, Any]:
    """The section-D document aggregated from the caches."""
    mined = [c for c in caches if usable(c)]
    return {
        "schema_version": MODEL_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": [{"id": c["id"], "arch": c["arch"], "release": c["release"]} for c in mined],
        "functions": {arch: function_rows(mined, arch) for arch in ("x86_64", "aarch64")},
    }


def write_model(document: dict[str, Any], path: Path) -> int:
    """Write *document* gzipped and compact; assert it loads for both arches."""
    payload = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    path.write_bytes(gzip.compress(payload, mtime=0))
    model = load_accessor_model(path)
    for arch in ("x86_64", "aarch64"):
        assert model.has_arch(arch), f"model has no {arch} functions"
    size = path.stat().st_size
    if size >= MODEL_SIZE_LIMIT:
        print(f"WARNING: model is {size} bytes, over the {MODEL_SIZE_LIMIT} limit", flush=True)
    return size


# --------------------------------------------------------------------------- report


def cell(row: dict[str, Any] | None) -> str:
    """One function x release cell of the coverage table."""
    if row is None:
        return "-"
    if row["status"] == "labelled":
        return f"{len(row['labels'])}/{row['unlabelled']}"
    reason = row["reason"] or ""
    return "absent" if reason.startswith(ABSENT_PREFIX) else f"refused: {reason}"


def table_lines(header: list[str], rows: list[list[str]]) -> list[str]:
    """A Markdown table."""
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    return lines + ["| " + " | ".join(row) + " |" for row in rows]


def function_table(caches: list[dict[str, Any]]) -> list[str]:
    """Function x release: ``labelled/unlabelled``, ``absent`` or the refusal."""
    rows = [[name] + [cell(c["functions"].get(name)) for c in caches]
            for name in CANDIDATE_FUNCTIONS]
    return table_lines(["function"] + [c["release"] for c in caches], rows)


def member_observers(cache: dict[str, Any]) -> dict[str, dict[str, int]]:
    """``struct.member -> {function: label count}`` for one dump."""
    seen: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for name, row in cache["functions"].items():
        for label in row["labels"]:
            seen[f"{label['struct']}.{label['member']}"][name] += 1
    return seen


def member_table(caches: list[dict[str, Any]]) -> list[str]:
    """Contract member x release: which functions observed it, with counts."""
    observers = [member_observers(c) for c in caches]
    rows = [[member, str(sum(1 for o in observers if o.get(member)))]
            + [", ".join(f"{f}({n})" for f, n in sorted(o.get(member, {}).items())) or "-"
               for o in observers]
            for member in CONTRACT_MEMBERS]
    return table_lines(["member", "kernels"] + [c["release"] for c in caches], rows)


def silent_functions(mined: list[dict[str, Any]]) -> list[str]:
    """Candidates that produced zero labels on every mined kernel."""
    return [name for name in CANDIDATE_FUNCTIONS
            if not any(c["functions"].get(name, {}).get("labels") for c in mined)]


def arch_section(arch: str, mined: list[dict[str, Any]]) -> list[str]:
    """The two tables for one architecture."""
    caches = sorted((c for c in mined if c["arch"] == arch), key=lambda c: c["release"])
    if not caches:
        return [f"## {arch}", "", "No dump mined.", ""]
    return [f"## {arch} ({len(caches)} kernels)", "",
            "### Functions (`labelled/unlabelled`, `absent`, or the refusal)", "",
            *function_table(caches), "", "### Contract members", "",
            *member_table(caches), ""]


def skip_lines(caches: list[dict[str, Any]]) -> list[str]:
    """One line per dump left out of the model: skipped while mining, or failing the census."""
    lines = [f"- `{c['id']}` ({c['release']}): {c['skipped']}" for c in caches
             if "skipped" in c]
    return lines + [
        f"- `{c['id']}` ({c['release']}): text check failed -- {label_yield(c):.2f} labels "
        f"per decoded candidate (< {MIN_LABEL_YIELD}); its labels are left out of the model"
        for c in caches if "functions" in c and not usable(c)]


def release_notes(caches: list[dict[str, Any]]) -> list[str]:
    """One line per dump whose banner release differs from its registry release."""
    return [f"- `{c['id']}`: keyed as `{c['release']}` (the anchored banner); the corpus "
            f"registry says `{c['release_registry']}` -- the registry is the owner's to fix"
            for c in caches if c.get("release_registry", c["release"]) != c["release"]]


def anchor_summary(cache: dict[str, Any]) -> str:
    """The delta choice and text self-test of one mined dump, for the timings list."""
    choice = cache.get("delta_choice")
    if not choice:
        return "anchor not recorded (cache predates delta_choice)"
    test = choice["text_self_test"]
    sound = sum(p["sound"] for p in test["functions"])
    return (f"table {choice['table_phys']} (hints {choice['table_hints']}), hit "
            f"{choice['hit_phys']} ({choice['comm']}), text self-test image start "
            f"{'sound' if test['image_start']['sound'] else 'unsound'}, "
            f"{sound}/{len(test['functions'])} functions")


def timing_lines(caches: list[dict[str, Any]]) -> list[str]:
    """One line per mined dump: timings, label yield, preamble share and its anchor."""
    return [f"- `{c['id']}`: {c['timings']}, label yield {label_yield(c):.2f}, "
            f"preamble share {text_share(c):.0%}; {anchor_summary(c)}"
            for c in caches if "functions" in c]


def write_report(caches: list[dict[str, Any]], log: list[str], size: int,
                 wall: float, path: Path = REPORT_PATH) -> None:
    """``experiments/accessor_model/report.md`` (or *path*)."""
    mined = [c for c in caches if usable(c)]
    skipped = skip_lines(caches)
    lines = [
        "# Accessor model mining report", "",
        f"Generated {datetime.now(timezone.utc).isoformat(timespec='seconds')}; "
        f"{len(mined)} dumps mined, {len(skipped)} skipped, model {size} bytes, "
        f"wall time this run {wall:.0f} s; cached per-dump mining time "
        f"{sum(sum(c['timings'].values()) for c in caches if 'timings' in c):.0f} s "
        f"(skipped dumps not included).", "",
        *arch_section("x86_64", mined), *arch_section("aarch64", mined),
        "## Functions with zero labels on every kernel", "",
        *(f"- `{name}`" for name in silent_functions(mined)), "",
        "## Skipped dumps", "", *(skipped or ["None."]), "",
        "## Release notes", "", *(release_notes(caches) or ["None."]), "",
        "## Exceptions this run", "", *(f"```\n{e}\n```" for e in log or ["None."]), "",
        "## Per-dump timings (s)", "", *timing_lines(caches), "",
    ]
    path.write_text("\n".join(lines))


# --------------------------------------------------------------------------- main


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", action="append", default=[], help="corpus id (repeatable)")
    parser.add_argument("--exclude", action="append", default=[], help="corpus id (repeatable)")
    parser.add_argument("--limit", type=int, default=0, help="mine at most N entries")
    parser.add_argument("--rerun", action="store_true", help="ignore existing caches")
    parser.add_argument("--no-mine", action="store_true", help="aggregate existing caches only")
    parser.add_argument("--cache-dir", type=Path, default=CACHE_DIR, help="per-dump cache dir")
    parser.add_argument("--out", type=Path, default=MODEL_PATH, help="model path (.json.gz)")
    parser.add_argument("--report", type=Path, default=REPORT_PATH, help="report path (.md)")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    start, log = time.monotonic(), list[str]()
    args.cache_dir.mkdir(parents=True, exist_ok=True)
    entries = corpus_entries(args)
    print(f"{len(entries)} BTF corpus entries", flush=True)
    for meta in entries if not args.no_mine else ():
        mined_or_cached(meta, args.rerun, log, args.cache_dir)
    every_entry = corpus_entries(argparse.Namespace(only=[], exclude=[], limit=0))
    caches = load_caches(every_entry, args.cache_dir)
    size = write_model(build_model(caches), args.out)
    write_report(caches, log, size, time.monotonic() - start, args.report)
    print(f"model {args.out} ({size} bytes); report {args.report}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
