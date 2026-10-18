"""Describe a raw ``.BTF`` blob without a memory image around it.

``/sys/kernel/btf/vmlinux`` is the literal blob a kernel embeds in its own
``.rodata``: a few megabytes, no process memory, nothing sensitive.  So when a
user reports that extraction found nothing on a kernel nobody here has a dump
of, the cheapest possible evidence is that file plus this report -- it answers
"what container version is this, and would the scanner and parser accept it?"
in one step, instead of shipping a multi-gigabyte image.

It is also how a container change gets diagnosed rather than guessed at.  The
report deliberately prints ``hdr_len`` and the section table even when the blob
parses cleanly, because those are the fields that moved in Linux 7.1 and 7.2.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, replace

from pakunoda.arch.base import Endianness
from pakunoda.core.constants import (
    BTF_HDR_MAX_SIZE,
    BTF_HDR_MIN_SIZE,
    BTF_HDR_WITH_LAYOUT_SIZE,
    BTF_MAGIC,
)
from pakunoda.errors import ParseError
from pakunoda.parsers.btf.header import BTFSections, decode_btf_sections
from pakunoda.parsers.btf.parser import BTFParser, BTFTypeTable

__all__ = ["BTFFileReport", "inspect_btf_blob"]


@dataclass(frozen=True)
class BTFFileReport:
    """What a raw BTF blob claims about itself, and whether it holds up."""

    size: int
    endianness: Endianness
    version: int
    flags: int
    hdr_len: int
    sections: BTFSections | None
    strings_start_with_nul: bool
    #: Whether the string section is actually inside the file. A truncated
    #: file has a perfectly consistent header describing bytes that are not
    #: there, and must not be reported as split BTF.
    strings_present: bool = False
    type_count: int = 0
    named_count: int = 0
    first_named_id: int | None = None
    first_named_name: str = ""
    struct_count: int = 0
    parse_error: str = ""

    @property
    def container(self) -> str:
        """Which era of ``struct btf_header`` this blob was written with."""
        if self.hdr_len == BTF_HDR_MIN_SIZE:
            return "legacy 24-byte header (Linux <= 7.0)"
        if self.hdr_len == BTF_HDR_WITH_LAYOUT_SIZE:
            return "32-byte header with layout fields (Linux >= 7.1)"
        return f"{self.hdr_len}-byte header (newer than this build knows)"

    @property
    def notes(self) -> tuple[str, ...]:
        """Anything an operator should know before trusting this blob.

        Derived rather than stored: every input is already a field here, and a
        stored copy would go stale the moment `replace` built a variant.
        """
        notes = list(self._flag_notes())
        if self.sections is None:
            notes.append(
                "the declared sections do not tile the payload: this is not a "
                "well-formed BTF header in either byte order"
            )
            return tuple(notes)
        notes.extend(self._section_notes(self.sections))
        return tuple(notes)

    def _flag_notes(self) -> tuple[str, ...]:
        """The note for a non-zero ``btf_header.flags``, if any."""
        if not self.flags:
            return ()
        return (
            f"btf_header.flags is {self.flags:#x}; every kernel to date "
            f"emits 0, so this container may carry a feature this build "
            f"does not model",
        )

    def _section_notes(self, sections: BTFSections) -> list[str]:
        """Notes about a section table that does tile the payload."""
        notes: list[str] = []
        if not self.strings_present:
            notes.append(
                f"the file is short of the {sections.total_size}-byte "
                f"payload its header declares: it is truncated, not split BTF"
            )
        if sections.extra:
            notes.append(
                f"{len(sections.extra)} section(s) beyond types/strings/"
                f"layout: a container newer than this build, parsed generically"
            )
        return notes

    @property
    def ok(self) -> bool:
        return not self.parse_error and self.sections is not None


def _read_endianness(data: bytes) -> Endianness | None:
    """Decide byte order from the magic alone, as the scanner does."""
    for order in (Endianness.LITTLE, Endianness.BIG):
        if struct.unpack_from(f"{order.value}H", data, 0)[0] == BTF_MAGIC:
            return order
    return None


def _first_named(table: BTFTypeTable) -> tuple[int | None, str]:
    """The lowest type id carrying a name, which sorted BTF pushes far out."""
    for entry in table:
        if entry.name:
            return entry.id, entry.name
    return None, ""


def inspect_btf_blob(data: bytes) -> BTFFileReport | None:
    """Describe *data*, or None if it does not open with a BTF magic."""
    if len(data) < BTF_HDR_MIN_SIZE:
        return None
    order = _read_endianness(data)
    if order is None:
        return None

    return _with_parse_result(_header_report(data, order), data, order)


def _header_report(data: bytes, order: Endianness) -> BTFFileReport:
    """The report fields that come from the header alone, before parsing."""
    version, flags = struct.unpack_from(f"{order.value}BB", data, 2)
    hdr_len = struct.unpack_from(f"{order.value}I", data, 4)[0]
    sections = _decode_sections(data, hdr_len, order)
    nul, strings_present = _string_section_state(data, hdr_len, sections)

    # Spelled out at both call sites rather than splatted from a dict: a
    # **kwargs splat is a hole in mypy's view of this constructor, and a
    # renamed field would then go uncaught at exactly the two places that
    # build the report.
    return BTFFileReport(
        size=len(data),
        endianness=order,
        version=version,
        flags=flags,
        hdr_len=hdr_len,
        sections=sections,
        strings_start_with_nul=nul,
        strings_present=strings_present,
    )


def _decode_sections(
    data: bytes, hdr_len: int, order: Endianness
) -> BTFSections | None:
    """The section table, or None when *hdr_len* cannot be a real header."""
    if BTF_HDR_MIN_SIZE <= hdr_len <= min(BTF_HDR_MAX_SIZE, len(data)):
        return decode_btf_sections(data[:hdr_len], hdr_len, order.value)
    return None


def _string_section_state(
    data: bytes, hdr_len: int, sections: BTFSections | None
) -> tuple[bool, bool]:
    """``(strings_start_with_nul, strings_present)`` for *data*."""
    if sections is None:
        return False, False
    str_start = hdr_len + sections.str_off
    strings_present = str_start < len(data)
    nul = strings_present and data[str_start] == 0
    return nul, strings_present


def _with_parse_result(
    base: BTFFileReport, data: bytes, order: Endianness
) -> BTFFileReport:
    """*base* completed with the parser's verdict on *data*."""
    try:
        table = BTFParser(endianness=order).parse(data)
    except ParseError as exc:
        return replace(base, parse_error=str(exc))

    first_id, first_name = _first_named(table)
    return replace(
        base,
        type_count=len(table),
        named_count=sum(1 for t in table if t.name),
        first_named_id=first_id,
        first_named_name=first_name,
        struct_count=len(table.structs) + len(table.unions),
    )
