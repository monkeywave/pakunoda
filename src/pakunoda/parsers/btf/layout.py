"""BTF kind layout — the kernel's own forward-compatibility mechanism.

Linux 7.1 (commit ``222edc843c15``) added an optional *layout* section to the
BTF container, and Linux 7.2 turns it on by default for vmlinux BTF
(``scripts/Makefile.btf``: ``--btf_features=layout`` for pahole >= 1.31).  It
is an array of ``struct btf_layout { u8 info_sz; u8 elem_sz; u16 flags; }``
indexed by kind, recording for every kind known at *encoding* time:

- ``info_sz`` -- fixed bytes following the 12-byte ``btf_type`` header
- ``elem_sz`` -- bytes per ``btf_vlen(t)`` element
- ``flags``   -- reserved upstream; carried here, not interpreted

That is precisely the question a linear type-section walk has to answer, and
answering it from the blob is the difference between skipping a kind this
parser has never heard of *exactly* and desynchronising the rest of the walk.
The commit that widened ``kind`` to seven bits says three more kinds (BTF
location information, inline sites) are already queued, so this is not
hypothetical.

Following libbpf, the blob's table is consulted **only for kinds this parser
does not know**; known kinds are sized from :data:`BUILTIN_KIND_LAYOUTS`, so a
hostile blob cannot talk us into mis-measuring a ``struct``.

To support a future kind, add one row to ``kinds.TRAILING_FIXED`` and/or
``kinds.TRAILING_PER_VLEN`` and one member to :class:`~.kinds.BTFKind`.  That
is the whole extension point; nothing else in this package needs to change.
Upstream's source of truth is the ``layouts[]`` table in
``tools/lib/bpf/btf.c``.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pakunoda.errors import CorruptedDataError, TruncatedDataError
from pakunoda.parsers.btf.kinds import (
    TRAILING_FIXED,
    TRAILING_PER_VLEN,
    BTFKind,
)

if TYPE_CHECKING:
    from pakunoda.parsers.btf.header import BTFSections

__all__ = [
    "BTFKindLayout",
    "BTFLayoutTable",
    "BUILTIN_KIND_LAYOUTS",
    "LAYOUT_ENTRY_SIZE",
    "layout_table_for",
]

#: ``sizeof(struct btf_layout)``.
LAYOUT_ENTRY_SIZE = 4


@dataclass(frozen=True, slots=True)
class BTFKindLayout:
    """How many trailing bytes one kind costs, beyond the 12-byte header."""

    info_sz: int
    elem_sz: int
    flags: int = 0

    @property
    def is_well_formed(self) -> bool:
        """Both sizes must be u32-aligned; libbpf rejects a blob otherwise."""
        return self.info_sz % 4 == 0 and self.elem_sz % 4 == 0

    def payload_size(self, vlen: int) -> int:
        """Trailing bytes for a type of this kind with ``vlen`` elements."""
        return self.info_sz + vlen * self.elem_sz


def _builtin_layouts() -> tuple[BTFKindLayout, ...]:
    """Derive the built-in table from the two dicts in ``kinds``.

    Derived rather than restated so the trailing-size numbers live in exactly
    one place: a second copy could silently disagree with the walk.
    """
    # Re-keyed by raw value rather than enumerated from the enum, so a kind
    # upstream adds out of order -- 22 before 20 and 21 land here -- leaves a
    # (0, 0) hole instead of raising at import time.
    fixed = {int(kind): size for kind, size in TRAILING_FIXED.items()}
    per_vlen = {int(kind): size for kind, size in TRAILING_PER_VLEN.items()}
    return tuple(
        BTFKindLayout(info_sz=fixed.get(value, 0), elem_sz=per_vlen.get(value, 0))
        for value in range(max(BTFKind) + 1)
    )


#: Indexed by kind, so ``BUILTIN_KIND_LAYOUTS[BTFKind.STRUCT].elem_sz == 12``.
BUILTIN_KIND_LAYOUTS: tuple[BTFKindLayout, ...] = _builtin_layouts()


@dataclass(frozen=True, slots=True)
class BTFLayoutTable:
    """Per-kind trailing sizes, blob-supplied for kinds we do not know.

    ``entries`` is the blob's own layout section when it carried one, and
    empty otherwise.
    """

    entries: tuple[BTFKindLayout, ...] = ()

    @property
    def from_blob(self) -> bool:
        """Whether the blob carried a layout section of its own."""
        return bool(self.entries)

    @classmethod
    def builtin(cls) -> BTFLayoutTable:
        """The table for a blob that carries no layout section."""
        return cls()

    @classmethod
    def from_section(cls, data: bytes, endian: str) -> BTFLayoutTable:
        """Decode a layout section.  Raises rather than guessing.

        ``endian`` is a :mod:`struct` byte-order prefix.  The ``u16`` flags
        field is byte-order sensitive, so this must not be skipped on a
        big-endian image.
        """
        if len(data) % LAYOUT_ENTRY_SIZE:
            raise CorruptedDataError(
                f"BTF layout section is {len(data)} bytes, not a whole "
                f"number of {LAYOUT_ENTRY_SIZE}-byte entries"
            )
        entries = tuple(
            BTFKindLayout(*struct.unpack_from(f"{endian}BBH", data, off))
            for off in range(0, len(data), LAYOUT_ENTRY_SIZE)
        )
        return cls(entries=entries)

    def get(self, kind: int) -> BTFKindLayout | None:
        """The layout for ``kind``, or None if no source describes it.

        Known kinds come from the built-in table even when the blob supplies
        one, mirroring libbpf: its ``btf_type_size()`` hard-codes the sizes it
        knows and falls back to ``btf_type_size_unknown()`` only for the rest.
        """
        if 0 <= kind < len(BUILTIN_KIND_LAYOUTS):
            return BUILTIN_KIND_LAYOUTS[kind]
        if 0 <= kind < len(self.entries):
            entry = self.entries[kind]
            return entry if entry.is_well_formed else None
        return None

    def payload_size(self, kind: int, vlen: int) -> int | None:
        """Trailing bytes after the 12-byte header, or None if unknowable.

        None is the caller's signal to reject the blob: a kind nobody can size
        cannot be skipped without desynchronising every type after it.
        """
        entry = self.get(kind)
        return None if entry is None else entry.payload_size(vlen)

    def payload_table(self) -> tuple[tuple[int, int] | None, ...]:
        """Flattened `(info_sz, elem_sz)` per kind, for the type walk.

        `payload_size` costs three Python calls and two bounds checks; on a
        vmlinux-scale blob that is ~170,000 of each. The walk asks this once
        and indexes it, which keeps the merge policy here rather than letting
        the parser re-derive it.
        """
        width = max(len(BUILTIN_KIND_LAYOUTS), len(self.entries))
        return tuple(
            None if (entry := self.get(kind)) is None
            else (entry.info_sz, entry.elem_sz)
            for kind in range(width)
        )

    def describes(self, kind: int) -> bool:
        """Whether the blob's own section carries an entry for ``kind``."""
        return 0 <= kind < len(self.entries)

    def validate_against_builtin(self) -> None:
        """Reject a blob whose layout contradicts us about a kind we decode.

        Only meaningful when :attr:`from_blob`.  If a blob claims ``struct``
        members are 16 bytes apart, the walk -- which sizes known kinds from
        the built-in table -- would read every struct in the image wrongly and
        still report success.  Refusing the blob beats emitting a confidently
        wrong profile.
        """
        # zip stops at the shorter sequence, which is exactly the "the blob
        # describes fewer kinds than we know" case libbpf tolerates.
        for value, (builtin, stated) in enumerate(
            zip(BUILTIN_KIND_LAYOUTS, self.entries, strict=False)
        ):
            if (stated.info_sz, stated.elem_sz) != (builtin.info_sz, builtin.elem_sz):
                raise CorruptedDataError(
                    f"BTF layout section disagrees about kind "
                    f"{BTFKind(value).name}: blob says "
                    f"info_sz={stated.info_sz} elem_sz={stated.elem_sz}, "
                    f"this parser decodes it as info_sz={builtin.info_sz} "
                    f"elem_sz={builtin.elem_sz}. Either the blob is corrupt, "
                    f"or this kind was added to BTFKind without its rows in "
                    f"kinds.TRAILING_FIXED / TRAILING_PER_VLEN"
                )


def layout_table_for(
    blob: bytes, sections: BTFSections, endian: str
) -> BTFLayoutTable:
    """The layout table a whole blob's type walk must use.

    Built-in when the header declares no layout section; otherwise decoded
    from the blob and checked against the built-in table.  Shared by the
    parser and the scanner so both size a candidate's types by one rule.
    Raises `TruncatedDataError` or `CorruptedDataError` rather than guessing.
    """
    if not sections.has_layout:
        return BTFLayoutTable.builtin()

    layout_start = sections.hdr_len + sections.layout_off
    layout_end = layout_start + sections.layout_len
    if layout_end > len(blob):
        raise TruncatedDataError("Layout section extends beyond BTF blob")

    layouts = BTFLayoutTable.from_section(blob[layout_start:layout_end], endian)
    layouts.validate_against_builtin()
    return layouts
