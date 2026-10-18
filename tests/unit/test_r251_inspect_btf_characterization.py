"""R251 characterization: pin `inspect_btf_blob` on paths the main tests skip.

Written alongside the function-length refactor, so the header-only fields and
the note ordering it moved into helpers stay exactly what they were.
"""

from __future__ import annotations

import struct

from pakunoda.arch.base import Endianness
from pakunoda.core.constants import BTF_HDR_MAX_SIZE, BTF_MAGIC, BTF_VERSION
from pakunoda.inspect_btf import inspect_btf_blob


def _header_only(hdr_len: int, flags: int = 0) -> bytes:
    """A 24-byte BTF header claiming *hdr_len*, followed by zero padding."""
    header = struct.pack(
        "<HBBIIIII", BTF_MAGIC, BTF_VERSION, flags, hdr_len, 0, 0, 0, 0
    )
    return header + b"\x00" * 8


class TestHeaderLengthOutOfRange:
    def test_hdr_len_beyond_the_file_yields_no_sections(self) -> None:
        report = inspect_btf_blob(_header_only(BTF_HDR_MAX_SIZE + 1))

        assert report is not None
        assert report.endianness is Endianness.LITTLE
        assert report.sections is None
        assert report.strings_present is False
        assert report.strings_start_with_nul is False
        assert not report.ok

    def test_flag_note_precedes_the_tiling_note(self) -> None:
        report = inspect_btf_blob(_header_only(BTF_HDR_MAX_SIZE + 1, flags=2))

        assert report is not None
        assert len(report.notes) == 2
        assert report.notes[0].startswith("btf_header.flags is 0x2;")
        assert "do not tile" in report.notes[1]
