"""Integration tests for pipeline error/degradation paths.

Validates the paper's graceful degradation claims:
- BTF corruption -> skip candidate, try next
- Kallsyms not found -> degrade (types-only ISF + warning)
- Arch detection failure -> error
- Research algorithm safety -> caught, pipeline continues

All synthetic dumps use minimal sizes to keep tests fast (<5s each).
Kallsyms scanning is mocked out in tests that don't exercise the
kallsyms path, since the real scanner is O(N) over the dump.
"""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path
from typing import Any
from unittest.mock import patch, MagicMock

import pytest

from pakunoda.config import PakunodaConfig
from pakunoda.core.dump_viability import PAGE_SIZE
from pakunoda.pipeline import Pipeline, PipelineResult


# ---------------------------------------------------------------------------
# Helpers: synthetic dump construction
# ---------------------------------------------------------------------------

_BANNER = (
    b"Linux version 6.1.0-test "
    b"(gcc (test) 12.0, x86_64-linux-gnu) #1\x00"
)
_BANNER_OFFSET = 0x100


def _make_btf_blob(
    strings: bytes | None = None,
    types: bytes | None = None,
    *,
    corrupt_magic: bool = False,
) -> bytes:
    """Build a minimal BTF blob with configurable corruption."""
    if strings is None:
        strings = b"\x00task_struct\x00pid\x00int\x00mm_struct\x00file\x00"
    if types is None:
        types = b""
        # type 1: INT "int" (name at offset 16 in default strings)
        info = (0 & 0xFFFF) | ((1 & 0x1F) << 24)
        types += struct.pack("<III", 16, info, 4)
        types += struct.pack("<I", (0x01 << 24) | 32)
        # type 2: STRUCT "task_struct" (name at offset 1) with 1 member
        info = (1 & 0xFFFF) | ((4 & 0x1F) << 24)
        types += struct.pack("<III", 1, info, 4)
        types += struct.pack("<III", 13, 1, 0)  # "pid", type=int, offset=0

    hdr_len = 24
    magic = 0x0000 if corrupt_magic else 0xEB9F

    header = struct.pack(
        "<HBBI IIII",
        magic, 1, 0, hdr_len,
        0, len(types), len(types), len(strings),
    )
    return header + types + strings


def _place_in_dump(
    dump_size: int,
    artifacts: list[tuple[int, bytes]],
) -> bytes:
    """Create a zero-filled dump and splice artifacts at given offsets."""
    data = bytearray(dump_size)
    for offset, blob in artifacts:
        data[offset : offset + len(blob)] = blob
    return bytes(data)


def _make_standard_dump(
    btf_blobs: list[tuple[int, bytes]] | None = None,
    include_banner: bool = True,
) -> bytes:
    """Build a synthetic dump with optional banner + BTF blobs.

    Default BTF offset at 0x01000100 (inside x86_64 scan region).
    """
    btf_offset = 0x0100_0100
    artifacts: list[tuple[int, bytes]] = []

    if include_banner:
        artifacts.append((_BANNER_OFFSET, _BANNER))

    if btf_blobs is not None:
        artifacts.extend(btf_blobs)
    else:
        artifacts.append((btf_offset, _make_btf_blob()))

    # Dump must cover highest offset + generous padding
    max_end = max(off + len(blob) for off, blob in artifacts) if artifacts else 4096
    dump_size = max_end + 4096
    return _place_in_dump(dump_size, artifacts)


def _run_pipeline(
    dump_data: bytes,
    config: PakunodaConfig | None = None,
) -> PipelineResult:
    """Write dump_data to a temp file and run the pipeline."""
    if config is None:
        config = PakunodaConfig(arch="x86_64", min_btf_size_bytes=32)

    with tempfile.NamedTemporaryFile(suffix=".raw", delete=False) as f:
        f.write(dump_data)
        path = Path(f.name)
    try:
        return Pipeline().run(path, config)
    finally:
        path.unlink()


def _stub_kallsyms_scan(self, dump, arch, config, deadline=None):
    """Stub that returns no kallsyms results (fast).

    *deadline* mirrors `Scanner.scan`: the pipeline hands the kallsyms scanner
    its clock so the deadline is observed inside the scan, and a stub that
    refused the argument would fail on arity rather than on behaviour.
    """
    return []


def _stub_kallsyms_can_run(self, dump, arch):
    """Stub that prevents kallsyms scanning."""
    return False


# ===================================================================
# BTF Corruption Recovery
# ===================================================================


class TestBTFCorruptionRecovery:
    """Paper claim: corrupt BTF -> skip to next candidate."""

    def test_corrupt_btf_magic_skipped(self) -> None:
        """Corrupt BTF magic (0x0000 instead of 0xEB9F) -> no BTF found.

        Pipeline should not crash; should report no-BTF error.
        """
        corrupt_blob = _make_btf_blob(corrupt_magic=True)
        dump = _make_standard_dump(
            btf_blobs=[(0x0100_0100, corrupt_blob)],
        )
        result = _run_pipeline(dump)

        # Pipeline should NOT crash
        assert result is not None
        # BTF with bad magic is invisible to the scanner (magic mismatch),
        # so pipeline reports "no BTF found" rather than parse failure.
        assert not result.success
        assert any("BTF" in e or "btf" in e.lower() for e in result.errors)

    @patch(
        "pakunoda.scanners.kallsyms_scanner.KallsymsScanner.can_run",
        _stub_kallsyms_can_run,
    )
    def test_two_btf_candidates_first_corrupt(self) -> None:
        """First BTF candidate has corrupt magic, second is valid.

        Scanner only sees the valid one (bad magic = not found), so
        pipeline succeeds using the second candidate.
        """
        corrupt_blob = _make_btf_blob(corrupt_magic=True)
        valid_blob = _make_btf_blob()
        # Place both in the scan region; scanner finds only the valid one
        dump = _make_standard_dump(
            btf_blobs=[
                (0x0100_0100, corrupt_blob),
                (0x0100_1000, valid_blob),
            ],
        )
        result = _run_pipeline(dump)

        assert result.success
        assert result.isf_json is not None

    @patch(
        "pakunoda.scanners.kallsyms_scanner.KallsymsScanner.can_run",
        _stub_kallsyms_can_run,
    )
    def test_btf_parse_error_caught_pipeline_continues(self) -> None:
        """When BTFParser.parse raises ParseError, pipeline catches it
        without surfacing a warning for a candidate too small to be a kernel's
        own BTF. With a second valid candidate, the pipeline succeeds using the
        fallback.

        This tests the error path at pipeline.py line ~239-245 where
        ParseError is caught per-candidate.
        """
        valid_blob = _make_btf_blob()
        dump = _make_standard_dump(
            btf_blobs=[
                (0x0100_0100, valid_blob),  # will be made to fail
                (0x0100_1000, valid_blob),  # fallback
            ],
        )

        # Patch the parser to fail on the first call, succeed on the second
        call_count = [0]

        from pakunoda.parsers.btf.parser import BTFParser
        from pakunoda.errors import ParseError as PakunodaParseError

        original_parse = BTFParser.parse

        def patched_parse(self, data):
            call_count[0] += 1
            if call_count[0] == 1:
                raise PakunodaParseError(
                    "Simulated corruption in first BTF candidate"
                )
            return original_parse(self, data)

        with patch.object(BTFParser, "parse", patched_parse):
            result = _run_pipeline(dump)

        # Pipeline should succeed using the second candidate
        assert result.success
        assert result.isf_json is not None
        # ...and *quietly*. These blobs are a few hundred bytes, far below
        # `KERNEL_BTF_MIN_TOTAL_SIZE`, so a failed parse of one is a false
        # positive of a two-byte magic sweep rather than a corrupted kernel
        # container, and surfacing it as an ISF warning is what buried the real
        # output on a 2.1 GB Ubuntu 26.04 capture: 22 such lines beside a
        # vmlinux BTF that had parsed perfectly. The loud path is still pinned,
        # on a kernel-sized candidate, by
        # `test_pipeline_orchestrator.TestExecuteWiring.test_btf_parse_failure_records_warning`.
        assert not [
            w for w in result.warnings
            if "corrupted" in w.lower() or "simulated" in w.lower()
        ], f"an incidental candidate should not warn, got: {result.warnings}"


# ===================================================================
# Kallsyms Missing
# ===================================================================


class TestKallsymsMissing:
    """Paper claim: no kallsyms -> degrade to types-only ISF."""

    @patch(
        "pakunoda.scanners.kallsyms_scanner.KallsymsScanner.can_run",
        _stub_kallsyms_can_run,
    )
    def test_btf_present_no_kallsyms_via_can_run(self) -> None:
        """Kallsyms scanner returns False for can_run -> no kallsyms.

        Pipeline should succeed with types-only ISF.
        """
        dump = _make_standard_dump()
        result = _run_pipeline(dump)

        # Pipeline succeeds (BTF parsed, ISF generated)
        assert result.success
        assert result.isf_json is not None
        # Should have types
        assert "user_types" in result.isf_json

    @patch(
        "pakunoda.scanners.kallsyms_scanner.KallsymsScanner.scan",
        _stub_kallsyms_scan,
    )
    @patch(
        "pakunoda.scanners.kallsyms_scanner.KallsymsScanner.can_run",
        lambda self, dump, arch: True,
    )
    def test_btf_present_kallsyms_empty_results(self) -> None:
        """Kallsyms scanner runs but finds nothing -> ISF with warning.

        Pipeline should succeed and warn about missing symbol addresses.
        """
        dump = _make_standard_dump()
        result = _run_pipeline(dump)

        assert result.success
        assert result.isf_json is not None
        assert "user_types" in result.isf_json
        # Pipeline warns about missing kallsyms
        assert any(
            "kallsyms" in w.lower() or "symbol" in w.lower()
            for w in result.warnings
        ), f"Expected kallsyms warning, got: {result.warnings}"

    def test_no_btf_no_kallsyms(self) -> None:
        """Dump with neither BTF nor kallsyms.

        Pipeline fails gracefully with clear error message.
        """
        # Small dump (32 MB of zeros + banner) -- no BTF, no kallsyms
        dump = _place_in_dump(
            0x0200_0000,
            [(_BANNER_OFFSET, _BANNER)],
        )
        result = _run_pipeline(dump)

        assert not result.success
        assert any("BTF" in e or "btf" in e.lower() for e in result.errors)
        # Should not have crashed (no unexpected error)
        assert not any("Unexpected" in e for e in result.errors)


# ===================================================================
# Architecture Detection
# ===================================================================


class TestArchDetection:
    """Paper claim: arch detection failure -> clear error."""

    def test_no_banner_auto_arch_defaults_to_x86(self) -> None:
        """Dump with no linux_banner, arch=auto.

        The pipeline defaults to x86_64 with a warning (not a hard
        abort) when no banner is found and arch=auto.
        """
        # Small dump with content but no banner. Not all-zero: a file with
        # no distinct pages at all is refused by the viability pre-flight
        # before arch detection is ever reached.
        dump = b"".join(
            struct.pack("<I", i + 1) * 1024 for i in range(1024)
        )
        result = _run_pipeline(
            dump,
            PakunodaConfig(arch="auto", min_btf_size_bytes=32),
        )

        # Pipeline should not crash; it defaults to x86_64 with a warning
        assert result is not None
        assert any(
            "architecture" in w.lower() or "detect" in w.lower()
            for w in result.warnings
        ), f"Expected arch detection warning, got: {result.warnings}"

    @patch(
        "pakunoda.scanners.kallsyms_scanner.KallsymsScanner.can_run",
        _stub_kallsyms_can_run,
    )
    def test_explicit_arch_bypasses_detection(self) -> None:
        """Explicit --arch=x86_64 skips auto-detection entirely.

        Pipeline should use the specified arch even without a banner.
        """
        # Dump with BTF but no banner
        btf_blob = _make_btf_blob()
        btf_offset = 0x0100_0100
        dump_size = btf_offset + len(btf_blob) + 4096
        dump = _place_in_dump(dump_size, [(btf_offset, btf_blob)])

        result = _run_pipeline(
            dump,
            PakunodaConfig(arch="x86_64", min_btf_size_bytes=32),
        )

        # Should succeed and use x86_64
        assert result.success
        assert result.architecture is not None
        assert result.architecture.name == "x86_64"

    def test_invalid_arch_name_errors(self) -> None:
        """Specifying a truly unregistered architecture name produces a
        clear ArchDetectionError.
        """
        dump = b"\x00" * 4096
        result = _run_pipeline(
            dump,
            PakunodaConfig(arch="sparc128", min_btf_size_bytes=32),
        )

        assert not result.success
        all_messages = " ".join(result.errors).lower()
        assert "sparc128" in all_messages or "unknown" in all_messages or "architecture" in all_messages, (
            f"Expected arch-related error, got: {result.errors}"
        )


# ===================================================================
# Research Algorithm Safety
# ===================================================================


class TestResearchAlgorithmSafety:
    """Paper claim: research errors are caught, pipeline continues."""

    @patch(
        "pakunoda.scanners.kallsyms_scanner.KallsymsScanner.can_run",
        _stub_kallsyms_can_run,
    )
    def test_unknown_research_algorithm_does_not_crash(self) -> None:
        """Enabling a non-existent research algorithm does not crash
        the pipeline.  The runner logs a warning and skips the unknown
        algorithm; the pipeline still succeeds with BTF+ISF output.
        """
        dump = _make_standard_dump()
        result = _run_pipeline(
            dump,
            PakunodaConfig(
                arch="x86_64",
                min_btf_size_bytes=32,
                research_algorithms=frozenset(["nonexistent_algo"]),
            ),
        )

        # Pipeline completes successfully — unknown algo is skipped
        assert result is not None
        assert result.success

    @patch(
        "pakunoda.scanners.kallsyms_scanner.KallsymsScanner.can_run",
        _stub_kallsyms_can_run,
    )
    def test_research_disabled_pipeline_succeeds(self) -> None:
        """With research disabled (default), BTF+ISF pipeline completes.

        This confirms that the core extraction path is independent
        of the research subsystem.
        """
        dump = _make_standard_dump()
        result = _run_pipeline(
            dump,
            PakunodaConfig(
                arch="x86_64",
                min_btf_size_bytes=32,
                # research_algorithms defaults to frozenset() (disabled)
            ),
        )

        assert result.success
        assert result.isf_json is not None
        assert "user_types" in result.isf_json


# ---------------------------------------------------------------------------
# Dump viability pre-flight: a failed acquisition must not be reported as a
# kernel without BTF. The Fortinet aarch64 capture that motivated this check
# was 2 GB of one repeated page, and the pipeline blamed CONFIG_DEBUG_INFO_BTF.
# ---------------------------------------------------------------------------


def _sentinel_dump(path: Path, pages: int = 64) -> Path:
    """A capture whose tool wrote the same placeholder for every frame."""
    page = b"rogue\x00" + b"\x00" * (PAGE_SIZE - 6)
    path.write_bytes(page * pages)
    return path


@pytest.fixture(scope="module")
def content_free_result(
    tmp_path_factory: pytest.TempPathFactory,
) -> PipelineResult:
    """One pipeline run over a placeholder-only dump, shared by its assertions."""
    dump = _sentinel_dump(tmp_path_factory.mktemp("rogue") / "rogue.raw")
    return Pipeline().run(dump, PakunodaConfig(arch="aarch64"))


def test_content_free_dump_aborts_with_viability_reason(
    content_free_result: PipelineResult,
) -> None:
    assert content_free_result.success is False
    assert len(content_free_result.errors) == 1
    assert "no recoverable memory content" in content_free_result.errors[0]
    assert "rogue" in content_free_result.errors[0]


def test_content_free_dump_does_not_blame_btf_config(
    content_free_result: PipelineResult,
) -> None:
    """The old message named a kernel option; the capture was the problem."""
    assert "CONFIG_DEBUG_INFO_BTF" not in " ".join(content_free_result.errors)


def test_content_free_dump_records_the_evidence(
    content_free_result: PipelineResult,
) -> None:
    assert content_free_result.viability is not None
    assert content_free_result.viability.is_viable is False
    assert content_free_result.viability.distinct_pages == 1
    assert content_free_result.viability.pages_examined == 64


def test_viability_check_can_be_skipped(tmp_path: Path) -> None:
    """The escape hatch reaches the scanners, which then report their own miss."""
    dump = _sentinel_dump(tmp_path / "rogue.raw")
    result = Pipeline().run(
        dump, PakunodaConfig(arch="aarch64", skip_viability_check=True)
    )

    assert result.success is False
    assert result.viability is None
    assert "no recoverable memory content" not in " ".join(result.errors)


# ---------------------------------------------------------------------------
# The no-BTF diagnosis reports what the run saw instead of asserting a cause.
# A placeholder that varies per frame passes the pre-flight and lands here, so
# this message -- not the gate -- is what has to stay honest.
# ---------------------------------------------------------------------------


def test_no_btf_message_blames_the_capture_when_nothing_was_found(
    tmp_path: Path,
) -> None:
    dump = tmp_path / "varied.raw"
    dump.write_bytes(b"".join(
        struct.pack("<I", i + 1) * 1024 for i in range(1024)
    ))
    result = Pipeline().run(dump, PakunodaConfig(arch="aarch64"))

    message = " ".join(result.errors)
    assert result.success is False
    assert "located nothing" in message
    assert "points at the capture" in message
    assert "CONFIG_DEBUG_INFO_BTF" not in message


def test_no_btf_message_names_what_was_located(tmp_path: Path) -> None:
    """With a banner present, a missing BTF really can be the kernel build."""
    dump = tmp_path / "banner.raw"
    body = bytearray(b"".join(
        struct.pack("<I", i + 1) * 1024 for i in range(1024)
    ))
    body[0x1000:0x1000 + len(_BANNER)] = _BANNER
    dump.write_bytes(bytes(body))
    result = Pipeline().run(dump, PakunodaConfig(arch="x86_64"))

    message = " ".join(result.errors)
    assert result.success is False
    assert "located linux_banner" in message
    assert "CONFIG_DEBUG_INFO_BTF" in message
