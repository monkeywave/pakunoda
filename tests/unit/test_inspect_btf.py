"""The offline BTF probe: `pakunoda inspect-btf`.

This command exists so a container change can be diagnosed from
``/sys/kernel/btf/vmlinux`` -- a few megabytes of the kernel's own .rodata --
rather than from a multi-gigabyte memory image.  The fields it prints are the
ones that moved in Linux 7.1 and 7.2, so the tests below assert on those
specifically.
"""

from __future__ import annotations

import json
import struct
from typing import TYPE_CHECKING

import pytest
from click.testing import CliRunner

from pakunoda.arch.base import Endianness
from pakunoda.cli import main
from pakunoda.core.constants import (
    BTF_HDR_MIN_SIZE,
    BTF_HDR_WITH_LAYOUT_SIZE,
    BTF_MAGIC,
    BTF_VERSION,
)
from pakunoda.inspect_btf import inspect_btf_blob
from pakunoda.parsers.btf.kinds import BTFKind
from tests.fixtures.generate_fixtures import (
    ABI_MIPS32BE,
    builtin_layout_section,
    make_btf_blob,
    make_btf_type,
)

if TYPE_CHECKING:
    from pathlib import Path

STRINGS = b"\x00int\x00alpha\x00beta\x00"


def _type(name_off: int, kind: int, vlen: int, size: int) -> bytes:
    return make_btf_type(name_off, kind, vlen, size)


def _int(name_off: int) -> bytes:
    return _type(name_off, BTFKind.INT, 0, 4) + struct.pack("<I", (1 << 24) | 32)


def _named_types() -> bytes:
    return _int(1) + _int(5) + _int(11)


def _legacy(types: bytes = b"", strings: bytes = STRINGS) -> bytes:
    return make_btf_blob(types or _named_types(), strings)


def _layout(extra: tuple[tuple[int, int], ...] = ()) -> bytes:
    return builtin_layout_section(extra=extra)


def _modern(types: bytes = b"", layout: bytes | None = None, flags: int = 0) -> bytes:
    types = types or _named_types()
    layout = _layout() if layout is None else layout
    if flags == 0:
        return make_btf_blob(types, STRINGS, layout_data=layout)
    # `make_btf_blob` writes a zero `btf_header.flags` by construction, and one
    # test needs to see a non-zero one reported, so that container alone is
    # still assembled here.
    str_off = len(types) + len(layout)
    header = struct.pack(
        "<HBBIIIIIII",
        BTF_MAGIC,
        BTF_VERSION,
        flags,
        BTF_HDR_WITH_LAYOUT_SIZE,
        0,
        len(types),
        str_off,
        len(STRINGS),
        len(types),
        len(layout),
    )
    return header + types + layout + STRINGS


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


class TestContainerIdentification:
    """Naming the era of the header is the whole point of the command."""

    def test_legacy_header(self) -> None:
        report = inspect_btf_blob(_legacy())
        assert report is not None
        assert report.hdr_len == BTF_HDR_MIN_SIZE
        assert "Linux <= 7.0" in report.container
        assert report.sections is not None and not report.sections.has_layout

    def test_modern_header_with_layout(self) -> None:
        report = inspect_btf_blob(_modern())
        assert report is not None
        assert report.hdr_len == BTF_HDR_WITH_LAYOUT_SIZE
        assert "Linux >= 7.1" in report.container
        assert report.sections is not None and report.sections.has_layout
        assert report.sections.layout_len == len(_layout())

    def test_header_newer_than_this_build(self) -> None:
        """A 40-byte header must be described, not refused outright."""
        types, layout, extra = _named_types(), _layout(), b"\xee" * 16
        extra_off = len(types) + len(layout)
        str_off = extra_off + len(extra)
        blob = (
            struct.pack(
                "<HBBIIIIIIIII",
                BTF_MAGIC,
                BTF_VERSION,
                0,
                40,
                0,
                len(types),
                str_off,
                len(STRINGS),
                len(types),
                len(layout),
                extra_off,
                len(extra),
            )
            + types
            + layout
            + extra
            + STRINGS
        )

        report = inspect_btf_blob(blob)

        assert report is not None
        assert "newer than this build knows" in report.container
        assert report.ok
        assert any("beyond types/strings/layout" in n for n in report.notes)


class TestVerdicts:
    def test_a_healthy_blob_reports_its_first_named_type(self) -> None:
        """Sorted BTF pushes that id far out; an operator needs to see it."""
        report = inspect_btf_blob(_modern())
        assert report is not None
        assert report.ok
        assert report.first_named_name == "int"
        assert report.named_count == 3

    def test_future_kind_is_skipped_via_the_layout_section(self) -> None:
        types = _type(0, 20, 2, 0) + b"\xaa" * 16 + _named_types()
        report = inspect_btf_blob(_modern(types, layout=_layout(((0, 8),))))
        assert report is not None
        assert report.ok
        assert report.type_count == 5  # void + the future kind + three INTs

    def test_split_btf_is_named_as_such(self) -> None:
        blob = _legacy(strings=b"int\x00alpha\x00beta\x00")
        report = inspect_btf_blob(blob)
        assert report is not None
        assert not report.strings_start_with_nul
        assert not report.ok

    def test_non_tiling_sections_are_flagged(self) -> None:
        blob = bytearray(_legacy())
        struct.pack_into("<I", blob, 16, 999)  # str_off, now leaving a gap
        report = inspect_btf_blob(bytes(blob))
        assert report is not None
        assert report.sections is None
        assert any("do not tile" in n for n in report.notes)

    def test_nonzero_header_flags_are_noted_but_not_fatal(self) -> None:
        report = inspect_btf_blob(_modern(flags=1))
        assert report is not None
        assert report.ok
        assert any("btf_header.flags" in n for n in report.notes)

    def test_not_btf_at_all(self) -> None:
        assert inspect_btf_blob(b"MZ\x90\x00" * 16) is None

    def test_a_file_too_short_to_hold_a_header(self) -> None:
        assert inspect_btf_blob(b"\x9f\xeb\x01\x00" * 4) is None

    def test_a_truncated_file_is_not_called_split_btf(self) -> None:
        """The two are indistinguishable from the header alone.

        Reporting a truncated file as split BTF would be a wrong verdict in
        the one command whose entire job is telling container problems apart.
        """
        blob = _modern()

        report = inspect_btf_blob(blob[: len(blob) - len(STRINGS) - 4])

        assert report is not None
        assert not report.strings_present
        assert not report.strings_start_with_nul
        assert any("truncated, not split BTF" in n for n in report.notes)

    def test_a_blob_with_no_named_types_reports_no_first_named(self) -> None:
        """Small enough to escape the integrity gates, so it parses."""
        types = _type(0, BTFKind.PTR, 0, 0) + _type(0, BTFKind.PTR, 0, 0)

        report = inspect_btf_blob(_legacy(types))

        assert report is not None
        assert report.ok
        assert report.first_named_id is None
        assert report.first_named_name == ""

    def test_big_endian_blob_is_detected(self) -> None:
        types = make_btf_type(1, int(BTFKind.INT), 0, 4, abi=ABI_MIPS32BE)
        types += ABI_MIPS32BE.pack("I", (1 << 24) | 32)
        blob = make_btf_blob(types, STRINGS, abi=ABI_MIPS32BE)

        report = inspect_btf_blob(blob)

        assert report is not None
        assert report.endianness is Endianness.BIG


class TestCommand:
    def test_exit_zero_and_prints_the_container(self, runner: CliRunner, tmp_path: Path) -> None:
        path = tmp_path / "vmlinux.btf"
        path.write_bytes(_modern())

        result = runner.invoke(main, ["inspect-btf", str(path)])

        assert result.exit_code == 0
        assert "Linux >= 7.1" in result.output
        assert "first named:" in result.output

    def test_exit_three_on_an_unparseable_blob(self, runner: CliRunner, tmp_path: Path) -> None:
        path = tmp_path / "split.btf"
        path.write_bytes(_legacy(strings=b"int\x00alpha\x00beta\x00"))

        result = runner.invoke(main, ["inspect-btf", str(path)])

        assert result.exit_code == 3

    def test_json_payload_carries_the_section_table(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        path = tmp_path / "vmlinux.btf"
        path.write_bytes(_modern())

        result = runner.invoke(main, ["inspect-btf", str(path), "--json"])

        payload = json.loads(result.output)
        assert payload["kind"] == "btf-report"
        assert payload["hdr_len"] == BTF_HDR_WITH_LAYOUT_SIZE
        assert payload["sections"]["layout_len"] == len(_layout())
        assert payload["base_btf"] is True

    def test_truncated_file_renders_without_claiming_split_btf(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        blob = _modern()
        path = tmp_path / "truncated.btf"
        path.write_bytes(blob[: len(blob) - len(STRINGS) - 4])

        result = runner.invoke(main, ["inspect-btf", str(path)])

        assert "split/module BTF" not in result.output
        assert "past end of file" in result.output

    def test_json_on_a_malformed_blob_carries_a_null_section_table(
        self, runner: CliRunner, tmp_path: Path
    ) -> None:
        blob = bytearray(_legacy())
        struct.pack_into("<I", blob, 16, 999)  # str_off, opening a gap
        path = tmp_path / "malformed.btf"
        path.write_bytes(bytes(blob))

        result = runner.invoke(main, ["inspect-btf", str(path), "--json"])

        assert result.exit_code == 3
        assert json.loads(result.output)["sections"] is None

    def test_refuses_a_file_that_is_not_btf(self, runner: CliRunner, tmp_path: Path) -> None:
        path = tmp_path / "notbtf.bin"
        path.write_bytes(b"MZ\x90\x00" * 16)

        result = runner.invoke(main, ["inspect-btf", str(path)])

        assert result.exit_code == 2
        assert "BTF magic" in result.output
