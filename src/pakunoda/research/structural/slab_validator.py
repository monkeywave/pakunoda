"""SlabValidator: cross-check BTF struct sizes against slab allocator."""

from __future__ import annotations

import logging
import struct
from typing import TYPE_CHECKING, Any

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult
from pakunoda.research.structural.signatures.matcher import _find_anchor_matches

if TYPE_CHECKING:
    from pakunoda.research.base import ResearchContext

logger = logging.getLogger(__name__)

# Well-known slab cache names to search for
_SLAB_CACHE_NAMES: tuple[bytes, ...] = (
    b"task_struct\x00",
    b"mm_struct\x00",
    b"vm_area_struct\x00",
    b"dentry\x00",
    b"inode_cache\x00",
    b"filp\x00",
    b"signal_cache\x00",
    b"sighand_cache\x00",
    b"files_cache\x00",
    b"fs_cache\x00",
    b"cred_jar\x00",
    b"pid\x00",
    b"sock_inode_cache\x00",
)


class SlabValidator(ResearchAlgorithmBase):
    """Cross-validate BTF struct sizes against slab allocator metadata.

    Scans the dump for slab cache name strings, then looks nearby for the
    kmem_cache descriptor to extract object_size, and compares that with
    the BTF struct size when a BTF table is present. Locating the
    descriptor needs ``page_offset_base`` from direct_mapping; without it
    only the BTF sizes are recorded.

    Provides object sizes but NOT field layouts.
    """

    @property
    def name(self) -> str:
        return "slab_validator"

    @property
    def mode(self) -> ResearchMode:
        return ResearchMode.VALIDATE

    @property
    def description(self) -> str:
        return "Slab allocator object size cross-validation"

    def can_run(self, context: ResearchContext) -> bool:
        # Most useful when BTF is available for comparison
        return super().can_run(context)

    def _execute(self, context: ResearchContext) -> list[ResearchResult]:
        dump = context.dump
        found_caches = _find_slab_caches(dump)

        if not found_caches:
            return [
                ResearchResult(
                    algorithm_name=self.name,
                    confidence=0.0,
                    evidence=("no slab cache names found in dump",),
                )
            ]

        size_mismatches, validation_report = _validate_caches(context, found_caches)
        return [self._build_result(found_caches, size_mismatches, validation_report)]

    def _build_result(
        self,
        found_caches: dict[str, list[int]],
        size_mismatches: dict[str, tuple[int, int]],
        validation_report: dict[str, Any],
    ) -> ResearchResult:
        """Assemble the result for a dump in which slab cache names were found."""
        confidence = min(0.7, 0.2 + 0.1 * len(found_caches))
        return ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"found {len(found_caches)} slab cache names",
                f"cache names: {', '.join(sorted(found_caches.keys()))}",
            ),
            size_mismatches=size_mismatches,
            validation_report=validation_report,
            metadata={"found_caches": found_caches},
        )


# Map slab cache names to BTF struct names
_CACHE_TO_STRUCT: dict[str, str] = {
    "task_struct": "task_struct",
    "mm_struct": "mm_struct",
    "vm_area_struct": "vm_area_struct",
    "dentry": "dentry",
    "inode_cache": "inode",
    "filp": "file",
    "signal_cache": "signal_struct",
    "sighand_cache": "sighand_struct",
    "files_cache": "files_struct",
    "fs_cache": "fs_struct",
    "cred_jar": "cred",
    "pid": "pid",
    "sock_inode_cache": "socket_alloc",
}


def _validate_caches(
    context: ResearchContext,
    found_caches: dict[str, list[int]],
) -> tuple[dict[str, tuple[int, int]], dict[str, Any]]:
    """Build the validation report, cross-checking BTF sizes when available."""
    size_mismatches: dict[str, tuple[int, int]] = {}
    validation_report: dict[str, Any] = {
        "caches_found": {k: len(v) for k, v in found_caches.items()},
    }

    btf_table = context.btf_table
    if btf_table is not None and hasattr(btf_table, "structs"):
        _cross_check_btf_sizes(
            context,
            found_caches,
            btf_table,
            validation_report,
            size_mismatches,
        )
    return size_mismatches, validation_report


def _cross_check_btf_sizes(
    context: ResearchContext,
    found_caches: dict[str, list[int]],
    btf_table: Any,
    validation_report: dict[str, Any],
    size_mismatches: dict[str, tuple[int, int]],
) -> None:
    """Record BTF sizes, then probe slab object sizes from memory and compare.

    A slab object size smaller than the BTF struct size is suspicious and
    is recorded as a mismatch ``(btf_size, slab_size)``. Probing is skipped
    when ``page_offset_base`` is unknown, since no name VA can be formed.
    """
    btf_sizes = {t.name: t.size for t in btf_table.structs}
    for cache_name in found_caches:
        struct_name = _CACHE_TO_STRUCT.get(cache_name, cache_name)
        if struct_name in btf_sizes:
            validation_report[f"{cache_name}_btf_size"] = btf_sizes[struct_name]

    page_offset_base = context.page_offset_base
    if page_offset_base is None:
        logger.debug("slab_validator: no page_offset_base; slab object sizes not probed")
        return
    endian_prefix = "<" if context.arch.endianness.value == "<" else ">"
    for cache_name, locations in found_caches.items():
        if not locations:
            continue
        obj_size = _probe_slab_object_size(
            context.dump, locations[0], locations[0] + page_offset_base, endian_prefix
        )
        if obj_size is None:
            continue
        validation_report[f"{cache_name}_slab_size"] = obj_size
        struct_name = _CACHE_TO_STRUCT.get(cache_name, cache_name)
        if struct_name in btf_sizes:
            btf_size = btf_sizes[struct_name]
            if obj_size < btf_size:
                size_mismatches[cache_name] = (btf_size, obj_size)


def _probe_slab_object_size(
    dump: Any,
    name_offset: int,
    name_va: int,
    endian_prefix: str,
) -> int | None:
    """Attempt to read kmem_cache.object_size near a cache name location.

    Searches 4 MiB either side of physical *name_offset* for an 8-byte value
    equal to *name_va* -- the string's direct-map virtual address, which is
    what kmem_cache.name holds -- and reads object_size relative to that slot.
    Returns the object_size, or None.
    """
    dump_len: int = len(dump)

    # Search a region around the name for pointers TO the name
    search_start = max(0, name_offset - 4 * 1024 * 1024)
    search_end = min(dump_len, name_offset + 4 * 1024 * 1024)
    chunk_size = 64 * 1024  # 64KB chunks

    for chunk_start in range(search_start, search_end, chunk_size):
        try:
            read_size = min(chunk_size + 8, dump_len - chunk_start)
            chunk = dump.read_chunk(chunk_start, read_size)
        except Exception:
            continue
        obj_size = _object_size_in_chunk(dump, chunk, chunk_start, name_va, endian_prefix)
        if obj_size is not None:
            return obj_size

    return None


def _object_size_in_chunk(
    dump: Any,
    chunk: bytes,
    chunk_start: int,
    name_va: int,
    endian_prefix: str,
) -> int | None:
    """Find a pointer equal to *name_va* in chunk and read its kmem_cache object_size."""
    for off in range(0, len(chunk) - 7, 8):
        ptr = struct.unpack_from(f"{endian_prefix}Q", chunk, off)[0]
        if ptr == name_va:
            obj_size = _object_size_for_name_pointer(dump, chunk_start + off, endian_prefix)
            if obj_size is not None:
                return obj_size
    return None


def _object_size_for_name_pointer(
    dump: Any,
    pointer_location: int,
    endian_prefix: str,
) -> int | None:
    """Read a sane object_size from the kmem_cache whose .name is at pointer_location.

    Assumes kmem_cache.name at offset 88-128 and (SLUB) object_size at offset
    24, 28 or 32; the first value in 32-32768 wins.
    """
    object_size_offsets = (24, 28, 32)
    for name_field_offset in (88, 96, 104, 112, 120, 128):
        struct_start = pointer_location - name_field_offset
        if struct_start < 0:
            continue

        for obj_size_off in object_size_offsets:
            try:
                raw = dump.read_chunk(struct_start + obj_size_off, 4)
                obj_size: int = int(struct.unpack_from(f"{endian_prefix}I", raw)[0])
                if 32 <= obj_size <= 32768:
                    return obj_size
            except Exception:
                continue
    return None


def _find_slab_caches(dump: Any) -> dict[str, list[int]]:
    """Search for slab cache name strings in the dump."""
    found_caches: dict[str, list[int]] = {}
    for name_bytes in _SLAB_CACHE_NAMES:
        name_str = name_bytes.rstrip(b"\x00").decode("ascii")
        matches = _find_anchor_matches(dump, name_bytes, max_matches=10)
        if matches:
            found_caches[name_str] = matches

    return found_caches
