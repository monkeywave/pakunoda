"""Tests for `core.isf_io`: telling a profile from a dump, and reading one.

The bug these exist to pin: `pakunoda info <a LiME dump>` used to open the
image in text mode and hand it to `json.load`, which raised an unhandled
`UnicodeDecodeError` at the first byte of the segment header. Every refusal
path below must produce a message, never an exception the caller did not name.
"""

from __future__ import annotations

import bz2
import gzip
import json
import lzma
from pathlib import Path

import pytest

from pakunoda.core.isf_io import (
    read_isf,
    refuse_on_sniff,
    sniff,
    vol3_discovery_problem,
)
from pakunoda.errors import NotAnISFError
from tests.conftest import isf, lime_header


def _write(directory: Path, name: str, payload: bytes) -> Path:
    path = directory / name
    path.write_bytes(payload)
    return path


def _lime_bytes() -> bytes:
    """A minimal one-segment LiME container."""
    return lime_header(0x1000, 0x1FFF) + b"\x00" * 0x1000


def _elf_bytes() -> bytes:
    """Just the magic and enough padding to fill the sniff window."""
    return b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 4096


class TestSniffDumps:
    """Container magic is the strongest evidence and must win outright."""

    def test_lime_magic_is_a_dump(self, tmp_path: Path) -> None:
        verdict = sniff(_write(tmp_path, "d.lime", _lime_bytes()))
        assert (verdict.kind, verdict.detail) == ("dump", "lime")

    def test_elf_magic_is_a_dump(self, tmp_path: Path) -> None:
        verdict = sniff(_write(tmp_path, "d.core", _elf_bytes()))
        assert (verdict.kind, verdict.detail) == ("dump", "elf")

    def test_headerless_binary_is_a_raw_dump(self, tmp_path: Path) -> None:
        """No magic and not text: what a flat physical image looks like."""
        payload = bytes(range(256)) * 16
        verdict = sniff(_write(tmp_path, "mem.raw", payload))
        assert (verdict.kind, verdict.detail) == ("dump", "raw")

    def test_magic_beats_the_extension(self, tmp_path: Path) -> None:
        """A raw image named .lime is raw; the corpus contains exactly this."""
        assert sniff(_write(tmp_path, "x.lime", b"\x00" * 64)).detail == "raw"


class TestSniffProfiles:
    def test_json_object_is_a_profile(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "p.json", json.dumps(isf()).encode())
        assert sniff(path).kind == "isf"

    def test_json_array_is_a_profile_candidate(self, tmp_path: Path) -> None:
        """A list must reach `read_isf` to be rejected *by name*.

        Routing it to the dump branch would trade the old `AttributeError` for
        a different wrong answer -- "this is a raw memory dump" -- rather than
        for a correct one.
        """
        assert sniff(_write(tmp_path, "l.json", b"[1, 2, 3]")).kind == "isf"

    def test_leading_whitespace_is_tolerated(self, tmp_path: Path) -> None:
        assert sniff(_write(tmp_path, "p.json", b"\n\n   {\"symbols\": {}}")).kind == "isf"

    def test_byte_order_mark_is_tolerated(self, tmp_path: Path) -> None:
        payload = b"\xef\xbb\xbf" + json.dumps(isf()).encode()
        assert sniff(_write(tmp_path, "bom.json", payload)).kind == "isf"

    def test_xz_is_a_profile(self, tmp_path: Path) -> None:
        payload = lzma.compress(json.dumps(isf()).encode())
        verdict = sniff(_write(tmp_path, "p.json.xz", payload))
        assert (verdict.kind, verdict.detail) == ("isf", "compressed")

    def test_a_gzip_profile_is_a_profile(self, tmp_path: Path) -> None:
        """Volatility 3 ships symbol packs as .json.gz as well as .json.xz.

        With no gzip rung this fell through to ``raw`` and `info` described a
        symbol file as a memory image.
        """
        payload = gzip.compress(json.dumps(isf()).encode())
        verdict = sniff(_write(tmp_path, "p.json.gz", payload))
        assert (verdict.kind, verdict.detail) == ("isf", "compressed")

    def test_a_bz2_profile_is_a_profile(self, tmp_path: Path) -> None:
        payload = bz2.compress(json.dumps(isf()).encode())
        assert sniff(_write(tmp_path, "p.json.bz2", payload)).kind == "isf"

    def test_a_truncated_xz_is_still_a_profile_not_a_dump(
        self, tmp_path: Path,
    ) -> None:
        """The xz rung is terminal precisely so this cannot be mislabelled.

        Decompressing to confirm the opening brace would fail on a truncated
        stream, and falling through to the dump rungs would then describe a
        damaged profile as a raw memory image -- a confidently wrong answer in
        place of "this profile is truncated".
        """
        payload = lzma.compress(json.dumps(isf()).encode())[:40]
        assert sniff(_write(tmp_path, "p.json.xz", payload)).kind == "isf"

    def test_a_multibyte_character_across_the_sniff_window(
        self, tmp_path: Path
    ) -> None:
        """The regression guard for decoding the head instead of comparing bytes.

        A fixed-length window can cut a UTF-8 sequence in half. A sniff that
        decoded it would raise on this perfectly good profile and, catching
        that, would call it a memory dump.
        """
        wide = isf(producer={"name": "ü" * 5000, "version": "1"})
        path = tmp_path / "wide.json"
        path.write_text(json.dumps(wide, ensure_ascii=False), encoding="utf-8")
        assert sniff(path).kind == "isf"


class TestSniffNeither:
    """The rung that stops an honest third answer from being forced into two."""

    def test_a_compressed_dump_is_named_as_one(self, tmp_path: Path) -> None:
        """`dump.lime.xz` is how these multi-gigabyte images get moved around.

        Classifying every compressed file as a profile sent this to `read_isf`,
        which pushed a memory image through a UTF-8 reader and printed the very
        ``byte 0xff in position 16`` error this module exists to stop showing.
        """
        payload = lzma.compress(_lime_bytes())
        verdict = sniff(_write(tmp_path, "dump.lime.xz", payload))
        assert (verdict.kind, verdict.detail) == ("neither", "compressed_dump")

    def test_a_compressed_elf_core_is_named_as_one(self, tmp_path: Path) -> None:
        payload = gzip.compress(_elf_bytes())
        assert sniff(_write(tmp_path, "core.gz", payload)).detail == "compressed_dump"

    def test_a_symbol_table_is_not_a_memory_dump(self, tmp_path: Path) -> None:
        """`System.map` files sit beside the dumps in this corpus."""
        lines = "".join(
            f"ffffffff8100{i:04x} T some_symbol_{i}\n" for i in range(200)
        )
        verdict = sniff(_write(tmp_path, "System.map", lines.encode()))
        assert (verdict.kind, verdict.detail) == ("neither", "text")

    def test_an_empty_file_is_named_as_one(self, tmp_path: Path) -> None:
        verdict = sniff(_write(tmp_path, "empty.json", b""))
        assert (verdict.kind, verdict.detail) == ("neither", "empty")

    def test_a_missing_file_does_not_raise(self, tmp_path: Path) -> None:
        assert sniff(tmp_path / "absent.json").kind == "neither"

    def test_a_two_byte_file_does_not_index_out_of_range(
        self, tmp_path: Path
    ) -> None:
        assert sniff(_write(tmp_path, "tiny", b"hi")).kind == "neither"


class TestRefusalMessages:
    def test_a_dump_is_named_rather_than_decoded(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "d.lime", _lime_bytes())
        message = refuse_on_sniff(path, sniff(path))
        assert "LiME memory dump" in message
        assert "pakunoda extract" in message

    def test_an_empty_file_is_offered_no_commands(self, tmp_path: Path) -> None:
        """Neither `extract` nor `info` can do anything with one."""
        path = _write(tmp_path, "empty", b"")
        message = refuse_on_sniff(path, sniff(path))
        assert "nothing to read" in message
        assert "pakunoda extract" not in message

    def test_a_compressed_dump_is_told_to_decompress(self, tmp_path: Path) -> None:
        """Decompression is the next step, so the paste-ready block is wrong.

        Offering ``pakunoda extract dump.lime.xz`` would hand the operator a
        command that fails: `MemoryDump` mmaps, so it cannot read the archive.
        The sentence names `extract` as what to run *on the result* instead.
        """
        path = _write(tmp_path, "dump.lime.xz", lzma.compress(_lime_bytes()))
        message = refuse_on_sniff(path, sniff(path))
        assert "decompress it first" in message
        assert "To build a profile from a memory dump:" not in message
        assert f"pakunoda extract {path}" not in message

    def test_a_path_with_a_space_is_shell_quoted(self, tmp_path: Path) -> None:
        directory = tmp_path / "temp extract dir"
        directory.mkdir()
        path = _write(directory, "d.lime", _lime_bytes())
        assert "'" in refuse_on_sniff(path, sniff(path))


class TestReadIsf:
    def test_plain_json_round_trips(self, tmp_path: Path) -> None:
        profile = isf(symbols={"linux_banner": {"address": 1}})
        path = _write(tmp_path, "p.json", json.dumps(profile).encode())
        assert read_isf(path) == profile

    def test_xz_round_trips(self, tmp_path: Path) -> None:
        profile = isf()
        payload = lzma.compress(json.dumps(profile).encode())
        assert read_isf(_write(tmp_path, "p.json.xz", payload)) == profile

    def test_xz_content_under_a_json_name(self, tmp_path: Path) -> None:
        """Magic beats suffix, so a mis-named cache entry still loads."""
        payload = lzma.compress(json.dumps(isf()).encode())
        assert read_isf(_write(tmp_path, "p.json", payload)) == isf()

    def test_a_byte_order_mark_does_not_break_the_parse(
        self, tmp_path: Path
    ) -> None:
        payload = b"\xef\xbb\xbf" + json.dumps(isf()).encode()
        assert read_isf(_write(tmp_path, "bom.json", payload)) == isf()

    def test_a_gzip_profile_round_trips(self, tmp_path: Path) -> None:
        payload = gzip.compress(json.dumps(isf()).encode())
        assert read_isf(_write(tmp_path, "p.json.gz", payload)) == isf()

    def test_a_bz2_profile_round_trips(self, tmp_path: Path) -> None:
        payload = bz2.compress(json.dumps(isf()).encode())
        assert read_isf(_write(tmp_path, "p.json.bz2", payload)) == isf()

    def test_binary_input_raises_the_typed_error(self, tmp_path: Path) -> None:
        """The reported crash: `UnicodeDecodeError` must not escape."""
        path = _write(tmp_path, "d.lime", _lime_bytes())
        with pytest.raises(NotAnISFError) as caught:
            read_isf(path)
        assert isinstance(caught.value.__cause__, UnicodeDecodeError)

    def test_malformed_json_raises_the_typed_error(self, tmp_path: Path) -> None:
        with pytest.raises(NotAnISFError) as caught:
            read_isf(_write(tmp_path, "bad.json", b'{"a":'))
        assert isinstance(caught.value.__cause__, json.JSONDecodeError)

    def test_a_json_list_is_rejected_by_name(self, tmp_path: Path) -> None:
        """Used to escape as ``'list' object has no attribute 'get'``."""
        with pytest.raises(NotAnISFError, match="JSON list"):
            read_isf(_write(tmp_path, "l.json", b"[1, 2, 3]"))

    def test_json_that_is_not_a_profile_is_rejected(self, tmp_path: Path) -> None:
        payload = json.dumps({"name": "pkg", "version": "1.0"}).encode()
        with pytest.raises(NotAnISFError, match="none of the sections"):
            read_isf(_write(tmp_path, "package.json", payload))

    def test_a_truncated_xz_stream_is_rejected(self, tmp_path: Path) -> None:
        payload = lzma.compress(json.dumps(isf()).encode())[:40]
        with pytest.raises(NotAnISFError):
            read_isf(_write(tmp_path, "p.json.xz", payload))

    def test_a_profile_missing_metadata_still_loads(self, tmp_path: Path) -> None:
        """The anti-over-reach guard.

        Reporting a missing section is `generators.isf_validator`'s job. If
        this loader rejected such a file first, `validate` would stop being the
        thing that names which section is absent, and
        `test_validate_invalid_isf_missing_metadata` would pass for the wrong
        reason.
        """
        payload = json.dumps(
            {"user_types": {}, "enums": {}, "symbols": {}, "base_types": {}}
        ).encode()
        assert "metadata" not in read_isf(_write(tmp_path, "p.json", payload))


class TestVol3DiscoveryProblem:
    """Whether Volatility 3 will ever look at the file ``-o`` just wrote.

    Volatility scans a ``-s`` directory for `VOL3_ISF_SUFFIXES` and nothing
    else, so an extension-less path is not "rejected" -- it is never opened,
    and the run reports no profile without mentioning the file. Measured: a
    Pixel 7 profile written as ``-o .../pixel7_neu2`` was invisible while a
    stale, unusable ``.json`` beside it was not.
    """

    def test_a_plain_json_name_is_fine(self) -> None:
        assert vol3_discovery_problem(Path("p.isf.json")) is None

    def test_an_extensionless_name_is_never_scanned(self) -> None:
        problem = vol3_discovery_problem(Path("pixel7_neu2"))

        assert problem is not None
        assert "will not see" in problem
        assert ".json" in problem

    def test_a_compressed_suffix_is_a_different_failure(self) -> None:
        """Found, then unopenable: Pakunoda writes plain JSON.

        Worth its own message. A test that only asked "is the suffix in the
        list" would call this one fine and leave the user with a decompression
        error they cannot place.
        """
        problem = vol3_discovery_problem(Path("p.json.xz"))

        assert problem is not None
        assert "fail to open" in problem

    def test_the_suffix_check_is_case_sensitive_as_volatility_is(self) -> None:
        assert vol3_discovery_problem(Path("p.JSON")) is not None
