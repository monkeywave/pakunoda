"""Synthesize data symbols by following pointers from init_task.

Reads pointer fields in init_task (using BTF field offsets) from
physical memory, follows pointer chains to discover related kernel
globals (init_files, init_mm, swapper_pg_dir, init_net, modules),
and de-shifts the runtime VAs to produce ISF symbol addresses.
"""

from __future__ import annotations

import logging
from typing import Any

from pakunoda.arch.base import ArchDefinition
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.init_task import InitTaskResult, btf_member_offset
from pakunoda.parsers.btf.parser import BTFTypeTable

logger = logging.getLogger(__name__)

# ARM64 VA_BITS=48: boundary between the linear/direct map (below) and
# the kernel image map (above).  Used to distinguish kernel-image VAs
# from linear-map VAs when synthesizing data symbols.
_KIMAGE_VA_FLOOR = 0xFFFF_8000_0000_0000

#: Appended to *warning_sink* when the ``modules`` scan ran and declined.
#:
#: The distinction the wording has to carry is that the symbol was refused, not
#: missed: `_walk_module_ring` accepts a candidate only when the whole ring reads
#: as ``struct module``, and on current kernels those structs live in the
#: module's own vmalloc image, which the kernel-image and linear-map
#: translations available here cannot reach. Every candidate therefore fails to
#: prove itself. Emitting the nearest one anyway is what made Volatility walk
#: the ``ftrace_events`` chain and report 1293 trace events as loaded modules.
MODULES_WITHHELD_WARNING = (
    "'modules' was withheld, not merely absent: the .data scan near init_task "
    "found no list_head it could prove heads the module list, because "
    "'struct module' lives in vmalloc space that this dump's kernel-image "
    "mapping cannot translate. Vol3 lsmod/check_modules will report no modules "
    "rather than walk an unproven list and print confident nonsense."
)


def synthesize_data_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    kaslr_shift: int,
    btf_table: BTFTypeTable,
    *,
    warning_sink: list[str] | None = None,
) -> dict[str, int]:
    """Follow pointers from init_task to synthesize missing data symbols.

    Uses BTF field offsets to read pointer fields from init_task in
    physical memory, then de-shifts the runtime VAs to produce ISF
    symbol addresses.

    Pointer chains::

        init_task.files      -> init_files   (files_struct)
        init_task.active_mm  -> init_mm      (mm_struct)
        init_mm.pgd          -> swapper_pg_dir (page table base)
        init_task.nsproxy    -> nsproxy.net_ns -> init_net (struct net)
        .data scan near init_task -> modules  (list_head sentinel)

    Note: init_task.mm is NULL for kernel threads (PID 0 = swapper).
    We use active_mm instead, which always points to init_mm.

    All steps are wrapped in try/except for graceful degradation —
    partial results are still useful (e.g. init_files alone unblocks
    Vol3 ASLR shift computation).

    *warning_sink*, when given, receives :data:`MODULES_WITHHELD_WARNING` if the
    ``modules`` scan ran and declined. It is an out-parameter for the same
    reason ``extract_and_deshift_kallsyms`` takes one: this function has no
    ``PipelineResult`` to write warnings into, and its plain ``dict`` return is
    what callers and tests depend on. Without it a deliberate refusal is
    indistinguishable to the caller from a symbol that was never looked for.
    """
    import struct as _struct

    synthesized: dict[str, int] = {}
    endian = arch.endianness
    ptr_size = arch.pointer_size
    ptr_fmt = f"{endian.value}Q" if ptr_size == 8 else f"{endian.value}I"
    delta = init_task.va_to_pa_delta

    # ARM64 VA_BITS=48 layout has TWO kernel mapping regions with
    # different VA-to-PA mappings:
    #   Linear/direct map:  0xFFFF_0000_0000_0000 .. 0xFFFF_7FFF_FFFF_FFFF
    #     phys = (va - PAGE_OFFSET) + PHYS_OFFSET
    #   Kernel image map:   0xFFFF_8000_0000_0000 .. 0xFFFF_FFFF_FFFF_FFFF
    #     phys = va - delta  (delta from self-ref list_head pointers)
    #
    # init_task sits in the kernel image map (.data section), but
    # active_mm may point to an mm_struct in the linear map region
    # (kernel allocates via slab / the linear map at runtime).
    # We must detect which region a VA is in to convert correctly.
    #
    # PHYS_OFFSET (memstart_addr) is the physical DRAM base — the
    # start of the first LiME segment.  PAGE_OFFSET = -(1 << VA_BITS)
    # maps the linear region starting at PHYS_OFFSET, so the
    # conversion is: phys = (va - PAGE_OFFSET) + PHYS_OFFSET.
    _LINEAR_MAP_CEILING = _KIMAGE_VA_FLOOR  # ARM64 VA_BITS=48
    _PAGE_OFFSET = 0xFFFF_0000_0000_0000  # -(1 << 48)

    # Derive PHYS_OFFSET from the dump's physical memory layout.
    phys_ranges = dump.format.physical_ranges()
    _PHYS_OFFSET = min(start for start, _ in phys_ranges) if phys_ranges else 0

    def _va_to_phys(va: int) -> int | None:
        """Convert a kernel VA to physical address.

        Detects linear-map vs kernel-image-map on ARM64 and uses the
        appropriate conversion.  Returns None if the result is
        negative or outside the dump's physical range.
        """
        if ptr_size == 8 and va < _LINEAR_MAP_CEILING:
            # Linear/direct mapping (ARM64):
            #   phys = (va - PAGE_OFFSET) + PHYS_OFFSET
            phys = (va - _PAGE_OFFSET) + _PHYS_OFFSET
        else:
            # Kernel image mapping: use the delta from init_task.
            phys = va - delta
        if phys < 0:
            return None
        return phys

    def _read_ptr(phys: int) -> int | None:
        """Read a pointer at *phys*, mask tags, validate as kernel VA."""
        try:
            raw = _struct.unpack(
                ptr_fmt, dump.read(phys, ptr_size),
            )[0]
        except Exception:
            return None
        if raw == 0:
            return None
        masked = arch.mask_pointer(raw)
        return masked if arch.is_kernel_va(masked) else None

    def _de_shift(runtime_va: int) -> int:
        """Convert runtime VA to de-shifted ISF base VA.

        Delegates so the de-shift arithmetic exists once in the codebase. The
        outer `mask_pointer` is what makes the delegation behaviour-identical:
        at shift 0 `deshift_va` returns the value untouched, where this used to
        mask it, and masking is idempotent on every architecture that defines
        one. `deshift_va` additionally leaves a non-kernel-VA alone, which is a
        no-op on the four pointer-derived call sites here -- `_read_ptr`
        already gates on `is_kernel_va` -- and on the two scanner-derived ones
        it can only avoid pushing an already-suspect value further out of range.
        """
        return arch.mask_pointer(arch.deshift_va(runtime_va, kaslr_shift))

    # --- init_files: init_task.files -> files_struct ---
    files_off = btf_member_offset(btf_table, "task_struct", "files")
    if files_off is not None:
        files_va = _read_ptr(init_task.phys + files_off)
        if files_va is not None:
            synthesized["init_files"] = _de_shift(files_va)
            logger.debug(
                "Pointer-following: init_task.files=%#x -> init_files=%#x",
                files_va, synthesized["init_files"],
            )

    # --- init_mm: init_task.active_mm -> mm_struct ---
    # (init_task.mm is NULL because swapper is a kernel thread)
    mm_va: int | None = None
    for mm_field in ("active_mm", "mm"):
        mm_off = btf_member_offset(btf_table, "task_struct", mm_field)
        if mm_off is not None:
            mm_va = _read_ptr(init_task.phys + mm_off)
            if mm_va is not None:
                synthesized["init_mm"] = _de_shift(mm_va)
                logger.debug(
                    "Pointer-following: init_task.%s=%#x -> init_mm=%#x",
                    mm_field, mm_va, synthesized["init_mm"],
                )
                break

    # --- swapper_pg_dir: init_mm.pgd -> pgd_t* ---
    #
    # On swapper (PID 0), active_mm borrows the LAST running
    # process's mm — it is NOT necessarily the static init_mm.
    # init_mm.pgd → swapper_pg_dir (kernel-image VA, 0xffff8000…),
    # whereas a user mm.pgd → user page table (linear-map VA,
    # 0xffff0000…).  We try active_mm first; if the pgd is in the
    # linear map we fall back to scanning .data for the real init_mm.
    pgd_off = btf_member_offset(btf_table, "mm_struct", "pgd")
    swapper_pgd_va: int | None = None

    if mm_va is not None and pgd_off is not None:
        mm_phys = _va_to_phys(mm_va)
        if mm_phys is not None:
            pgd_va = _read_ptr(mm_phys + pgd_off)
            if pgd_va is not None:
                # Check: is pgd in kernel-image range?  If yes this
                # is the real init_mm and pgd == swapper_pg_dir.
                if pgd_va >= _KIMAGE_VA_FLOOR:
                    swapper_pgd_va = pgd_va
                    logger.debug(
                        "Pointer-following: init_mm.pgd=%#x "
                        "(kernel-image range) -> swapper_pg_dir",
                        pgd_va,
                    )
                else:
                    # active_mm is a user-space mm.  Need to find
                    # the static init_mm by scanning .data.
                    logger.debug(
                        "active_mm.pgd=%#x is linear-map (user mm);"
                        " falling back to init_mm scan", pgd_va,
                    )

    # Fallback: scan .data near init_task for init_mm.
    # init_mm is the ONLY mm_struct whose pgd points to the
    # kernel-image range (swapper_pg_dir is a static linker symbol
    # at 0xffff8000…).  Empirical distance from init_task to
    # init_mm is 800 KB – 1.6 MB, so a ±4 MB window covers it.
    if swapper_pgd_va is None and pgd_off is not None:
        mm_count_off = btf_member_offset(btf_table, "mm_struct", "mm_count")
        mm_users_off = btf_member_offset(btf_table, "mm_struct", "mm_users")
        swapper_pgd_va = _scan_for_kernel_pgd(
            dump, arch, init_task.phys, pgd_off,
            mm_count_off=mm_count_off,
            mm_users_off=mm_users_off,
        )

    if swapper_pgd_va is not None:
        synthesized["swapper_pg_dir"] = _de_shift(swapper_pgd_va)
        logger.debug(
            "swapper_pg_dir=%#x (runtime VA %#x)",
            synthesized["swapper_pg_dir"], swapper_pgd_va,
        )

    # --- init_net: init_task.nsproxy -> nsproxy.net_ns -> net ---
    # Vol3 sockstat needs init_net to access network namespace data.
    init_net_va = _follow_nsproxy_to_init_net(
        btf_table, init_task.phys,
        btf_member_offset, _read_ptr, _va_to_phys,
    )
    if init_net_va is not None:
        synthesized["init_net"] = _de_shift(init_net_va)
        logger.debug(
            "Pointer-following: init_task.nsproxy"
            ".net_ns=%#x -> init_net=%#x",
            init_net_va, synthesized["init_net"],
        )

    # --- modules: scan .data near init_task for modules list_head ---
    # Vol3 check_modules needs the 'modules' symbol to walk the
    # loaded module list.  The sentinel is a standalone list_head in
    # .data — not reachable from init_task via pointer chains.
    # We scan ±4 MB and validate by following next→struct module.name.
    mod_list_off = btf_member_offset(btf_table, "module", "list")
    mod_name_off = btf_member_offset(btf_table, "module", "name")
    if mod_list_off is not None and mod_name_off is not None:
        modules_va = _scan_for_modules_list(
            dump, arch, init_task.phys,
            mod_list_off, mod_name_off,
            va_to_phys=_va_to_phys,
            va_pa_delta=delta,
        )
        if modules_va is not None:
            synthesized["modules"] = _de_shift(modules_va)
            logger.debug(
                "modules list_head=%#x (runtime VA %#x)",
                synthesized["modules"], modules_va,
            )
        elif warning_sink is not None:
            # One warning for the decision, not one per rejected candidate: the
            # scan rejects every candidate in the window (109 of them on the
            # dump that needs this path) for the same single reason.
            #
            # Reported only to a caller that asked for the verdict. The scan
            # runs even when `modules` is already known from kallsyms, and
            # nothing is withheld from a caller that already has the symbol.
            logger.warning(MODULES_WITHHELD_WARNING)
            warning_sink.append(MODULES_WITHHELD_WARNING)

    return synthesized


# ------------------------------------------------------------------
# Pointer-chain helpers
# ------------------------------------------------------------------


def _follow_nsproxy_to_init_net(
    btf_table: BTFTypeTable,
    init_task_phys: int,
    _btf_member_offset: Any,
    _read_ptr: Any,
    _va_to_phys: Any,
) -> int | None:
    """Follow init_task.nsproxy -> nsproxy.net_ns to find init_net VA.

    Returns the runtime VA of init_net, or None if any step fails.
    """
    nsproxy_off = _btf_member_offset(btf_table, "task_struct", "nsproxy")
    if nsproxy_off is None:
        return None
    nsproxy_va = _read_ptr(init_task_phys + nsproxy_off)
    if nsproxy_va is None:
        return None
    nsproxy_phys = _va_to_phys(nsproxy_va)
    if nsproxy_phys is None:
        return None
    net_ns_off = _btf_member_offset(btf_table, "nsproxy", "net_ns")
    if net_ns_off is None:
        return None
    result: int | None = _read_ptr(nsproxy_phys + net_ns_off)
    return result


# ------------------------------------------------------------------
# Scan for init_mm in .data section
# ------------------------------------------------------------------


def _scan_for_kernel_pgd(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    pgd_byte_offset: int,
    *,
    mm_count_off: int | None = None,
    mm_users_off: int | None = None,
) -> int | None:
    """Find swapper_pg_dir by scanning for init_mm near init_task.

    init_mm is the only ``mm_struct`` whose ``pgd`` field points to
    the kernel-image mapping (0xffff8000… on ARM64 VA_BITS=48).
    All user-space mm_structs have ``pgd`` in the linear/direct map
    (0xffff0000…).  We exploit this unique discriminator, plus
    validate ``mm_count`` (should be 1) and ``mm_users`` (≥ 1).

    Scans ±4 MB of physical memory around *init_task_phys* at
    8-byte (pointer-aligned) granularity.

    Returns the runtime VA of swapper_pg_dir, or None.
    """
    import struct as _struct

    SCAN_RADIUS = 4 * 1024 * 1024
    STEP = 8  # pointer-aligned (mm_struct may not be cache-line aligned)
    endian = arch.endianness.value
    ptr_size = arch.pointer_size
    ptr_fmt = f"{endian}Q" if ptr_size == 8 else f"{endian}I"
    i32_fmt = f"{endian}i"

    # Determine the maximum field offset we need to read.
    max_field = pgd_byte_offset + ptr_size
    if mm_count_off is not None:
        max_field = max(max_field, mm_count_off + 4)
    if mm_users_off is not None:
        max_field = max(max_field, mm_users_off + 4)

    scan_start = max(0, init_task_phys - SCAN_RADIUS)
    scan_size = 2 * SCAN_RADIUS
    need = scan_size + max_field

    try:
        window = dump.read(scan_start, need)
    except Exception:
        return None
    if len(window) < max_field:
        return None

    best_va: int | None = None
    best_dist = scan_size  # pick candidate closest to init_task

    for off in range(0, len(window) - max_field, STEP):
        pgd_val = _struct.unpack_from(ptr_fmt, window, off + pgd_byte_offset)[0]
        if pgd_val == 0:
            continue
        masked = arch.mask_pointer(pgd_val)
        # Must be in kernel-image range AND page-aligned (≥4 KB).
        if masked < _KIMAGE_VA_FLOOR or (masked & 0xFFF) != 0:
            continue

        # Validate mm_count: init_mm has mm_count ≥ 1 (always
        # referenced by the kernel).  Upper bound filters noise.
        if mm_count_off is not None:
            mm_count = _struct.unpack_from(
                i32_fmt, window, off + mm_count_off,
            )[0]
            if mm_count < 1 or mm_count > 10:
                continue

        # Validate mm_users: init_mm has mm_users ≥ 1.  Upper
        # bound 1000 is generous (typical value is 2).
        if mm_users_off is not None:
            mm_users = _struct.unpack_from(
                i32_fmt, window, off + mm_users_off,
            )[0]
            if mm_users < 1 or mm_users > 1000:
                continue

        # Pick the candidate closest to init_task.
        dist = abs((scan_start + off) - init_task_phys)
        if dist < best_dist:
            best_dist = dist
            best_va = masked
            logger.debug(
                "init_mm candidate at phys %#x "
                "(pgd=%#x, mm_count=%s, dist=%d)",
                scan_start + off, masked,
                mm_count if mm_count_off is not None else "?",
                dist,
            )

    if best_va is not None:
        logger.info(
            "Found init_mm via .data scan: pgd (swapper_pg_dir) "
            "= %#x (%d bytes from init_task)",
            best_va, best_dist,
        )
    return best_va


# ------------------------------------------------------------------
# Scan for modules list_head in .data section
# ------------------------------------------------------------------

# The kernel loader normalises a module name to an identifier, so
# `struct module.name` is alphanumerics plus `_`/`-`.  Requiring that
# rather than mere printability is what rejects a `task_struct.comm`
# such as `kworker/0:1`, whose `/` and `:` are not legal here.
_MODULE_NAME_BYTES = frozenset(
    b"abcdefghijklmnopqrstuvwxyz"
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    b"0123456789_-"
)

# Termination bound for the ring walk.  Real module counts are in the
# low hundreds; this only has to stop a walk over corrupt data.
_MAX_MODULE_RING = 1024


def _module_name_len(ptr_size: int) -> int:
    """Kernel ``MODULE_NAME_LEN``, defined as ``64 - sizeof(unsigned long)``.

    Derived rather than assumed: it is 56 on LP64 and 60 on a 32-bit
    kernel, and getting it wrong makes a name that fills the field read as
    unterminated, which rejects the whole ring.
    """
    return 64 - ptr_size


def _is_plausible_module_name(name: bytes) -> bool:
    """Whether *name* could be a `struct module.name` value."""
    return bool(name) and all(b in _MODULE_NAME_BYTES for b in name)


def _read_module_name(
    dump: MemoryDump,
    mod_list_phys: int,
    mod_list_off: int,
    mod_name_off: int,
    name_len: int,
) -> bytes | None:
    """Read the name of the module whose `list` member is at *mod_list_phys*."""
    mod_base_phys = mod_list_phys - mod_list_off
    if mod_base_phys < 0:
        return None
    try:
        raw = dump.read(mod_base_phys + mod_name_off, name_len)
    except Exception:
        return None
    nul = raw.find(b"\x00")
    if nul < 1:
        return None
    return raw[:nul]


def _walk_module_ring(
    dump: MemoryDump,
    arch: ArchDefinition,
    sentinel_va: int,
    first_entry_va: int,
    *,
    ptr_fmt: str,
    ptr_size: int,
    va_to_phys: Any,
    mod_list_off: int,
    mod_name_off: int,
) -> int | None:
    """Count the modules on the ring anchored at *sentinel_va*.

    Returns the entry count when the ring closes back on the sentinel and
    *every* entry reads as a `struct module`, otherwise None.

    Checking one entry is not enough, because any static `list_head` in
    `.data` heads a perfectly consistent doubly-linked ring.  The decoy
    that motivated this walk is `ftrace_events`, whose members are
    `trace_event_call` structs beginning with their own `list` at offset
    0; the first of them happened to carry printable bytes at the module
    `name` offset, which was all the previous single-entry check asked
    for.  Requiring the whole ring to close and every name on it to be
    identifier-like rejects it, and rejected all 109 candidates the scan
    produced on the one dump that needs this path.

    A consequence worth stating: on current kernels `struct module` lives
    inside the module's own image in vmalloc space, which the caller's
    kernel-image delta cannot translate, so entries read as garbage and
    this returns None.  Declining is the intended outcome -- an unproven
    `modules` address makes Volatility walk the wrong list and report
    confident nonsense, which is worse than a missing symbol.
    """
    import struct as _struct

    name_len = _module_name_len(ptr_size)
    seen: set[int] = set()
    entry_va = first_entry_va
    for count in range(1, _MAX_MODULE_RING + 1):
        if entry_va in seen:
            return None  # a ring that closes on itself, not on the sentinel
        seen.add(entry_va)
        entry_phys = va_to_phys(entry_va)
        if entry_phys is None or entry_phys < 0:
            return None
        name = _read_module_name(
            dump, entry_phys, mod_list_off, mod_name_off, name_len,
        )
        if name is None or not _is_plausible_module_name(name):
            return None
        try:
            raw_next = _struct.unpack(
                ptr_fmt, dump.read(entry_phys, ptr_size),
            )[0]
        except Exception:
            return None
        entry_va = arch.mask_pointer(raw_next)
        if entry_va == sentinel_va:
            return count
    return None


def _scan_for_modules_list(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task_phys: int,
    mod_list_off: int,
    mod_name_off: int,
    *,
    va_to_phys: Any,
    va_pa_delta: int,
) -> int | None:
    """Find the ``modules`` list_head by scanning .data near init_task.

    The ``modules`` global is a ``list_head`` sentinel linking all
    loaded ``struct module`` instances via their ``list`` member.
    We validate candidates by following ``next`` to a putative
    module, then checking that its ``name`` field is printable
    ASCII and its ``list.prev`` points back to the sentinel
    (doubly-linked consistency).

    Those checks establish only that the candidate heads *a* consistent
    ring, which every static ``list_head`` in ``.data`` also does, so a
    surviving candidate is then handed to :func:`_walk_module_ring` to
    confirm that the whole ring reads as modules.  Without that step the
    scan picked ``event_initcall_finish`` on a
    ``CONFIG_KALLSYMS_ALL=n`` ARM64 kernel -- a ``trace_event_call`` on
    the ``ftrace_events`` chain, 0x468 bytes from ``init_task`` and so
    closer than the real sentinel -- which made Volatility's ``lsmod``
    report 1293 trace events instead of 46 modules.

    *va_to_phys* translates kernel VAs to physical addresses,
    handling both kernel-image and linear-map regions on ARM64.
    Module structs are slab-allocated and may reside in the linear
    map, so a simple kernel-image delta is insufficient.

    *va_pa_delta* is the kernel-image mapping offset, used only for
    the sentinel itself (which lives in ``.data``).

    Returns the runtime VA of the sentinel, or None.
    """
    import struct as _struct

    SCAN_RADIUS = 4 * 1024 * 1024
    STEP = 8
    endian = arch.endianness.value
    ptr_size = arch.pointer_size
    ptr_fmt = f"{endian}Q" if ptr_size == 8 else f"{endian}I"

    scan_start = max(0, init_task_phys - SCAN_RADIUS)
    scan_size = 2 * SCAN_RADIUS
    lh_size = 2 * ptr_size  # next + prev

    try:
        window = dump.read(scan_start, scan_size + lh_size)
    except Exception:
        return None
    if len(window) < lh_size:
        return None

    best_va: int | None = None
    best_dist = scan_size

    for off in range(0, len(window) - lh_size, STEP):
        next_val = _struct.unpack_from(ptr_fmt, window, off)[0]
        prev_val = _struct.unpack_from(
            ptr_fmt, window, off + ptr_size,
        )[0]
        if next_val == 0 or prev_val == 0:
            continue
        next_m = arch.mask_pointer(next_val)
        prev_m = arch.mask_pointer(prev_val)
        if not arch.is_kernel_va(next_m) or not arch.is_kernel_va(prev_m):
            continue

        candidate_phys = scan_start + off
        # Sentinel is in .data (kernel image), so use the image delta.
        candidate_va = candidate_phys + va_pa_delta

        if next_m == candidate_va and prev_m == candidate_va:
            continue  # empty list -- no modules loaded

        # Module structs may be in a different VA region (linear map
        # on ARM64), so use the region-aware va_to_phys converter.
        mod_list_phys = va_to_phys(next_m)
        if mod_list_phys is None or mod_list_phys < 0:
            continue

        # Doubly-linked invariant: module.list.prev must point back
        # to the sentinel VA for this to be a valid list_head pair.
        try:
            prev_of_next = _struct.unpack(
                ptr_fmt,
                dump.read(mod_list_phys + ptr_size, ptr_size),
            )[0]
        except Exception:
            continue
        if arch.mask_pointer(prev_of_next) != candidate_va:
            continue

        name = _read_module_name(
            dump, mod_list_phys, mod_list_off, mod_name_off,
            _module_name_len(ptr_size),
        )
        if name is None or not _is_plausible_module_name(name):
            continue

        # Checked before the ring walk, not after: the walk's only effect
        # is to accept or reject, so a candidate already farther from
        # init_task than the incumbent can never win and need not be
        # walked.  On the one dump that needs this path that prunes about
        # half of the walks.
        dist = abs(candidate_phys - init_task_phys)
        if dist >= best_dist:
            continue

        # Everything above validates that this is *a* consistent
        # doubly-linked ring, which any static list_head also is.  Walk
        # the whole ring and require every entry to read as a module
        # before believing it is *the* module list.
        ring_len = _walk_module_ring(
            dump, arch, candidate_va, next_m,
            ptr_fmt=ptr_fmt,
            ptr_size=ptr_size,
            va_to_phys=va_to_phys,
            mod_list_off=mod_list_off,
            mod_name_off=mod_name_off,
        )
        if ring_len is None:
            continue

        best_dist = dist
        best_va = candidate_va
        logger.debug(
            "modules candidate at phys %#x (VA %#x, "
            "first module=%s, modules on ring=%d, dist=%d)",
            candidate_phys, candidate_va,
            name.decode("ascii", errors="replace"), ring_len, dist,
        )

    if best_va is not None:
        logger.info(
            "Found modules list_head via .data scan: "
            "VA=%#x (%d bytes from init_task)",
            best_va, best_dist,
        )
    return best_va
