"""Extract struct field layouts from ISF profiles for Profile HMM training.

Reads Volatility 3 ISF (Intermediate Symbol Format) JSON profiles ---
optionally xz-compressed --- and converts forensically important struct
definitions into sequences of :class:`FieldRecord` observations suitable
for training Profile HMMs.
"""

from __future__ import annotations

import json
import logging
import lzma
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from pakunoda.research.hmm.alphabet import (
    FieldRecord,
    FieldTypeSymbol,
    classify_isf_field,
    coarsen_field_record,
    resolve_isf_field_size,
)

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Target struct types for HMM training
# ---------------------------------------------------------------------------

TARGET_STRUCT_TYPES: tuple[str, ...] = (
    "task_struct",
    "mm_struct",
    "file",
    "inode",
    "dentry",
    "socket",
    "module",
    "net_device",
    "sk_buff",
    "super_block",
    "cred",
    "list_head",
    "vm_area_struct",
    "fs_struct",
    "mount",
)

# ---------------------------------------------------------------------------
# Struct layout dataclass
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StructLayout:
    """Complete field layout for a single struct type from one ISF profile."""

    struct_name: str
    kernel_version: str
    distro: str
    total_size: int
    fields: tuple[FieldRecord, ...]  # sorted by offset


# ---------------------------------------------------------------------------
# Version / distro extraction helpers
# ---------------------------------------------------------------------------

_BANNER_VERSION_RE = re.compile(r"Linux version (\S+)")

_DISTRO_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("ubuntu", "ubuntu"),
    ("debian", "debian"),
    ("fedora", "fedora"),
    ("centos", "centos"),
    ("rhel", "rhel"),
    ("suse", "suse"),
    ("arch", "arch"),
    ("gentoo", "gentoo"),
    ("alpine", "alpine"),
)


def _extract_banner(metadata: dict[str, Any]) -> str:
    """Return the raw banner string from ISF metadata, or empty."""
    linux = metadata.get("linux")
    if not isinstance(linux, dict):
        return ""
    return str(linux.get("banner", ""))


# ---------------------------------------------------------------------------
# ISFExtractor
# ---------------------------------------------------------------------------


class ISFExtractor:
    """Extract struct field layouts from ISF JSON profiles."""

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def extract_from_file(self, path: Path) -> dict[str, StructLayout]:
        """Load an ISF JSON file and extract target struct layouts.

        Supports both plain ``.json`` and xz-compressed ``.json.xz`` files.
        """
        isf = self._load_isf(path)
        kernel_version = self._extract_kernel_version(isf.get("metadata", {}))
        distro = self._extract_distro(isf.get("metadata", {}))
        return self.extract_from_dict(isf, kernel_version, distro)

    def extract_from_dict(
        self,
        isf: dict[str, Any],
        kernel_version: str = "",
        distro: str = "",
    ) -> dict[str, StructLayout]:
        """Extract target struct layouts from an already-parsed ISF dict."""
        base_types: dict[str, Any] = isf.get("base_types", {})
        user_types: dict[str, Any] = isf.get("user_types", {})
        results: dict[str, StructLayout] = {}

        for struct_name in TARGET_STRUCT_TYPES:
            struct_def = user_types.get(struct_name)
            if struct_def is None:
                logger.debug("Struct %s not found in profile", struct_name)
                continue
            layout = self._build_layout(
                struct_name,
                struct_def,
                base_types,
                user_types,
                kernel_version,
                distro,
            )
            results[struct_name] = layout

        return results

    # ------------------------------------------------------------------ #
    # Metadata extraction
    # ------------------------------------------------------------------ #

    def _extract_kernel_version(self, metadata: dict[str, Any]) -> str:
        """Extract kernel version string from ISF metadata."""
        banner = _extract_banner(metadata)
        match = _BANNER_VERSION_RE.search(banner)
        if match:
            return match.group(1)
        # Fallback: check symbols[].name for "vmlinux-X.Y.Z-..."
        linux = metadata.get("linux")
        for sym in linux.get("symbols", []) if isinstance(linux, dict) else []:
            name = sym.get("name", "")
            ver_match = re.search(r"vmlinux-(\S+)", name)
            if ver_match:
                return ver_match.group(1)
        logger.warning("Could not extract kernel version from metadata")
        return ""

    def _extract_distro(self, metadata: dict[str, Any]) -> str:
        """Extract distribution name from ISF metadata."""
        banner = _extract_banner(metadata).lower()
        for keyword, distro_name in _DISTRO_KEYWORDS:
            if keyword in banner:
                return distro_name
        return "unknown"

    # ------------------------------------------------------------------ #
    # File loading
    # ------------------------------------------------------------------ #

    @staticmethod
    def _load_isf(path: Path) -> dict[str, Any]:
        """Load and parse an ISF JSON file, with optional xz decompression."""
        raw_bytes: bytes
        if path.suffix == ".xz":
            raw_bytes = lzma.decompress(path.read_bytes())
        else:
            raw_bytes = path.read_bytes()
        return dict(json.loads(raw_bytes))

    # ------------------------------------------------------------------ #
    # Layout building
    # ------------------------------------------------------------------ #

    def _build_layout(
        self,
        struct_name: str,
        struct_def: dict[str, Any],
        base_types: dict[str, Any],
        user_types: dict[str, Any],
        kernel_version: str,
        distro: str,
    ) -> StructLayout:
        """Build a StructLayout from a single struct definition.

        Applies symbol coarsening so that training symbols match what
        the runtime FieldTypeClassifier produces (LIST_HEAD → PTR,
        CALLBACK → PTR, ATOMIC → INT32, etc.). Without this, HMM
        models trained on fine-grained ISF symbols score poorly
        against coarse runtime observations.
        """
        total_size: int = struct_def.get("size", 0)
        fields = self._extract_struct(
            struct_name,
            struct_def,
            base_types,
            user_types,
        )
        # Coarsen symbols for training/runtime parity
        fields = [coarsen_field_record(f) for f in fields]
        return StructLayout(
            struct_name=struct_name,
            kernel_version=kernel_version,
            distro=distro,
            total_size=total_size,
            fields=tuple(fields),
        )

    def _extract_struct(
        self,
        struct_name: str,
        struct_def: dict[str, Any],
        base_types: dict[str, Any],
        user_types: dict[str, Any],
    ) -> list[FieldRecord]:
        """Extract field records from a struct definition.

        Returns fields sorted by offset with padding gaps inserted.
        """
        raw_fields = struct_def.get("fields", {})
        records: list[FieldRecord] = []

        for field_name, field_def in raw_fields.items():
            record = self._make_field_record(
                field_name,
                field_def,
                base_types,
                user_types,
            )
            if record is not None:
                records.append(record)

        records.sort(key=lambda r: r.offset)
        total_size: int = struct_def.get("size", 0)
        return self._detect_padding(records, total_size)

    def _make_field_record(
        self,
        field_name: str,
        field_def: dict[str, Any],
        base_types: dict[str, Any],
        user_types: dict[str, Any],
    ) -> FieldRecord | None:
        """Create a single FieldRecord from an ISF field definition."""
        type_desc: dict[str, Any] = field_def.get("type", {})
        offset: int = field_def.get("offset", 0)

        symbol = classify_isf_field(type_desc, base_types, user_types)
        size = resolve_isf_field_size(type_desc, base_types, user_types)
        type_detail = self._format_type_detail(type_desc)

        return FieldRecord(
            name=field_name,
            offset=offset,
            size=size,
            symbol=symbol,
            type_detail=type_detail,
        )

    # ------------------------------------------------------------------ #
    # Padding detection
    # ------------------------------------------------------------------ #

    def _detect_padding(
        self,
        fields: list[FieldRecord],
        total_size: int,
    ) -> list[FieldRecord]:
        """Insert PADDING FieldRecords for gaps between fields."""
        result: list[FieldRecord] = []
        cursor = 0

        for field in fields:
            if field.offset > cursor:
                result.append(self._make_padding(cursor, field.offset - cursor))
            result.append(field)
            cursor = max(cursor, field.offset + field.size)

        if cursor < total_size:
            result.append(self._make_padding(cursor, total_size - cursor))

        return result

    @staticmethod
    def _make_padding(offset: int, size: int) -> FieldRecord:
        """Create a PADDING FieldRecord."""
        return FieldRecord(
            name="__padding",
            offset=offset,
            size=size,
            symbol=FieldTypeSymbol.PADDING,
            type_detail=f"padding[{size}]",
        )

    # ------------------------------------------------------------------ #
    # Type detail formatting
    # ------------------------------------------------------------------ #

    @staticmethod
    def _format_type_detail(type_desc: dict[str, Any]) -> str:
        """Produce a human-readable string for a type descriptor."""
        kind: str = type_desc.get("kind", "")
        name: str = type_desc.get("name", "")

        match kind:
            case "base":
                return name
            case "pointer":
                return ISFExtractor._format_pointer_detail(type_desc.get("subtype", {}))
            case "struct" | "union" | "enum":
                return f"{kind} {name}"
            case "array":
                count = type_desc.get("count", 0)
                sub = type_desc.get("subtype", {})
                sub_name = sub.get("name", "?")
                return f"{sub_name}[{count}]"
            case "bitfield":
                return f"bitfield({type_desc.get('bit_size', '?')})"
            case _:
                return kind or "unknown"

    @staticmethod
    def _format_pointer_detail(sub: dict[str, Any]) -> str:
        """Format a pointer descriptor from its *sub* (pointee) type descriptor."""
        sub_name = sub.get("name", "void")
        sub_kind = sub.get("kind", "")
        if sub_kind == "function":
            return "func_ptr"
        return f"*{sub_kind} {sub_name}" if sub_kind else f"*{sub_name}"
