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


def synthesize_data_symbols(
    dump: MemoryDump,
    arch: ArchDefinition,
    init_task: InitTaskResult,
    kaslr_shift: int,
    btf_table: BTFTypeTable,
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

        # Validate that the module's name field is printable ASCII.
        mod_base_phys = mod_list_phys - mod_list_off
        if mod_base_phys < 0:
            continue
        try:
            name_bytes = dump.read(mod_base_phys + mod_name_off, 56)
        except Exception:
            continue
        nul = name_bytes.find(b"\x00")
        if nul < 1:
            continue
        name = name_bytes[:nul]
        if not all(32 <= b < 127 for b in name):
            continue

        dist = abs(candidate_phys - init_task_phys)
        if dist < best_dist:
            best_dist = dist
            best_va = candidate_va
            logger.debug(
                "modules candidate at phys %#x (VA %#x, "
                "first module=%s, dist=%d)",
                candidate_phys, candidate_va,
                name.decode("ascii", errors="replace"), dist,
            )

    if best_va is not None:
        logger.info(
            "Found modules list_head via .data scan: "
            "VA=%#x (%d bytes from init_task)",
            best_va, best_dist,
        )
    return best_va
