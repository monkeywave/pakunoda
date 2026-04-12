"""SlabValidator: cross-check BTF struct sizes against slab allocator."""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from pakunoda.research.base import ResearchAlgorithmBase, ResearchMode, ResearchResult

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

    Scans for slab cache name strings in .rodata, then looks nearby
    for the kmem_cache descriptor to extract object_size. Compares
    against BTF-derived struct sizes.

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

        # Search for slab cache names
        found_caches = _find_slab_caches(dump)

        if not found_caches:
            return [ResearchResult(
                algorithm_name=self.name,
                confidence=0.0,
                evidence=("no slab cache names found in dump",),
            )]

        # Compare with BTF sizes if available
        size_mismatches: dict[str, tuple[int, int]] = {}

        validation_report: dict[str, Any] = {
            "caches_found": {k: len(v) for k, v in found_caches.items()},
        }

        # Cross-check against BTF sizes if available
        btf_table = context.btf_table
        if btf_table is not None and hasattr(btf_table, 'structs'):
            # Map slab cache names to BTF struct names
            cache_to_struct = {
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
            btf_sizes = {t.name: t.size for t in btf_table.structs}
            for cache_name in found_caches:
                struct_name = cache_to_struct.get(cache_name, cache_name)
                if struct_name in btf_sizes:
                    btf_size = btf_sizes[struct_name]
                    validation_report[f"{cache_name}_btf_size"] = btf_size

            # Probe actual object sizes from memory
            endian_prefix = "<" if context.arch.endianness.value == "<" else ">"
            for cache_name, locations in found_caches.items():
                if locations:
                    obj_size = _probe_slab_object_size(
                        dump, locations[0], endian_prefix,
                    )
                    if obj_size is not None:
                        validation_report[f"{cache_name}_slab_size"] = obj_size
                        # Cross-check against BTF
                        struct_name = cache_to_struct.get(cache_name, cache_name)
                        if struct_name in btf_sizes:
                            btf_size = btf_sizes[struct_name]
                            # Slab size < BTF size is suspicious
                            if obj_size < btf_size:
                                size_mismatches[cache_name] = (btf_size, obj_size)

        confidence = min(0.7, 0.2 + 0.1 * len(found_caches))

        return [ResearchResult(
            algorithm_name=self.name,
            confidence=confidence,
            evidence=(
                f"found {len(found_caches)} slab cache names",
                f"cache names: {', '.join(sorted(found_caches.keys()))}",
            ),
            size_mismatches=size_mismatches,
            validation_report=validation_report,
            metadata={"found_caches": found_caches},
        )]


def _probe_slab_object_size(
    dump: Any,
    name_offset: int,
    endian_prefix: str,
) -> int | None:
    """Attempt to read kmem_cache.object_size near a cache name location.

    The cache name string lives in .rodata and is referenced by
    kmem_cache.name (a pointer). The kmem_cache struct is in .data.

    Strategy: search backward from name_offset for a pointer that
    points to name_offset (the kmem_cache.name field). Then read
    the object_size field at a known offset from the struct start.

    Returns the object_size if found, None otherwise.
    """
    import struct as struct_mod

    # On SLUB (most modern kernels), object_size is at offset 24, 28, or 32
    _OBJECT_SIZE_OFFSETS = (24, 28, 32)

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

        for off in range(0, len(chunk) - 7, 8):
            ptr = struct_mod.unpack_from(f"{endian_prefix}Q", chunk, off)[0]
            if ptr == name_offset:
                # Found a pointer to our cache name.
                # kmem_cache.name is typically at offset 88-128 in the struct,
                # so struct start is approximately (chunk_start + off) - offset.
                for name_field_offset in (88, 96, 104, 112, 120, 128):
                    struct_start = chunk_start + off - name_field_offset
                    if struct_start < 0:
                        continue

                    for obj_size_off in _OBJECT_SIZE_OFFSETS:
                        try:
                            raw = dump.read_chunk(
                                struct_start + obj_size_off, 4,
                            )
                            obj_size: int = int(struct_mod.unpack_from(
                                f"{endian_prefix}I", raw,
                            )[0])
                            # Sanity check: object_size should be 32-32768
                            if 32 <= obj_size <= 32768:
                                return obj_size
                        except Exception:
                            continue

    return None


def _find_slab_caches(dump: Any) -> dict[str, list[int]]:
    """Search for slab cache name strings in the dump."""
    found_caches: dict[str, list[int]] = {}
    dump_len: int = len(dump)
    chunk_size = 1024 * 1024  # 1 MB

    for name_bytes in _SLAB_CACHE_NAMES:
        name_str = name_bytes.rstrip(b"\x00").decode("ascii")
        matches: list[int] = []

        for chunk_start in range(0, dump_len, chunk_size):
            if len(matches) >= 10:
                break
            try:
                chunk = dump.read_chunk(
                    chunk_start,
                    min(chunk_size + len(name_bytes), dump_len - chunk_start),
                )
            except Exception:
                continue
            search_offset = 0
            while len(matches) < 10:
                pos = chunk.find(name_bytes, search_offset)
                if pos == -1:
                    break
                matches.append(chunk_start + pos)
                search_offset = pos + 1

        if matches:
            found_caches[name_str] = matches

    return found_caches
