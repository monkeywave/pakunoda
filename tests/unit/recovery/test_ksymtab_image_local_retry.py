"""Tests for the ``__ksymtab`` carve's retry inside the delta-implied image.

A dump can hold more than one byte-identical copy of the kernel image -- on
arm64 the EFI stub leaves the loaded copy behind when it relocates -- and the
banner the pipeline verified need not sit in the copy that runs. Measured on
fedora-40 6.8.5 and debian-12 6.1 arm64 under ``kallsyms_regime="none"``: the
banner hint sat in a stale copy, the banner-local tier ended the search on the
stale copy's ``__ksymtab_strings``, and its table -- genuine, but in the wrong
copy -- failed every value gate under the vmcoreinfo delta, so the carve
declined with ``KSYMTAB_NO_TABLE_WARNING``.

The fixture reproduces that shape in miniature: two identical images 512 KiB
apart, a banner in each, the hint on the stale (lower) one, and the delta on
the running (higher) one. The banner radii and the table-search reach are
shrunk so a 1 MiB dump separates the two copies the way megabytes do on a real
capture. The properties pinned are that the retry names the running copy's
exports, that it is never consulted when the first walk already found a table,
that it re-walks no blob the first walk tried, and that it has nothing to
retry against without a delta or an image window.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

import pakunoda.recovery.ksymtab as ksymtab
from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.recovery.ksymtab import (
    _KERNEL_BLOB_TOKENS,
    KSYMTAB_NO_TABLE_WARNING,
    LAYOUT_PREL32_V3,
    _best_image_local_table,
    _image_local_regions,
    _rank_strings_blobs,
    carve_ksymtab,
)
from tests.conftest import image_va_floor

if TYPE_CHECKING:
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition

_DUMP_SIZE = 0x10_0000
_COPY_SHIFT = 0x8_0000  # the stale copy sits this far below the running one
_RUNNING_TABLE = 0xA_0000
_TABLE_TO_STRINGS = 0x1_0000
_TABLE_TO_BANNER = 0x1_8000
_N_EXPORTS = 10
_ENTRY_SIZE = 12  # LAYOUT_PREL32_V3
_BANNER = b"Linux version 6.8.5-test (builder@host) #1 SMP\n\x00"

_ARCHES = [X86_64Arch(), AArch64Arch()]
_ARCH_IDS = ["x86_64", "aarch64"]


def _tokens() -> list[str]:
    """Enough names to clear `_KERNEL_BLOB_TOKENS`, opening with real anchors."""
    anchors = ["jiffies", "printk", "system_wq", "module_layout"]
    return anchors + [f"exported_sym_{i}" for i in range(_KERNEL_BLOB_TOKENS + 64)]


def _image(arch: ArchDefinition) -> tuple[bytes, dict[str, int], int]:
    """One image (table, strings, banner) laid out from its table, plus its truth.

    PREL32 entries are self-relative, so the same bytes placed at any physical
    offset decode as a table there -- which is exactly why a stale copy reads
    as genuine until a delta asks where its values are virtually.
    """
    floor = image_va_floor(arch)
    delta = floor - _RUNNING_TABLE
    tokens = _tokens()
    # The framing NUL sits one byte early so the first token -- the blob's
    # start -- keeps the table's 4-byte phase: the sweep steps from
    # ``blob.start - _TABLE_SEARCH_BACK``, as it does on a real image.
    strings = bytearray(b"\x00")
    starts = []
    for token in tokens:
        starts.append(_TABLE_TO_STRINGS - 1 + len(strings))
        strings += token.encode("ascii") + b"\x00"
    table = bytearray()
    expected: dict[str, int] = {}
    for i in range(_N_EXPORTS):
        entry = i * _ENTRY_SIZE
        value_rel = (i + 1) * 0x1000
        table += struct.pack("<iii", value_rel - entry, starts[i] - (entry + 4), 0)
        expected[tokens[i]] = _RUNNING_TABLE + value_rel + delta
    image = bytearray(_TABLE_TO_BANNER + len(_BANNER))
    image[0 : len(table)] = table
    image[_TABLE_TO_STRINGS - 1 : _TABLE_TO_STRINGS - 1 + len(strings)] = strings
    image[_TABLE_TO_BANNER:] = _BANNER
    return bytes(image), expected, delta


def _write_two_copies(tmp_path: Path, arch: ArchDefinition) -> tuple[Path, dict[str, int], int]:
    image, expected, delta = _image(arch)
    buf = bytearray(_DUMP_SIZE)
    for start in (_RUNNING_TABLE - _COPY_SHIFT, _RUNNING_TABLE):
        buf[start : start + len(image)] = image
    path = tmp_path / "two_copies.raw"
    path.write_bytes(bytes(buf))
    return path, expected, delta


_STALE_BANNER = _RUNNING_TABLE - _COPY_SHIFT + _TABLE_TO_BANNER
_RUNNING_BANNER = _RUNNING_TABLE + _TABLE_TO_BANNER


@pytest.fixture(autouse=True)
def _megabytes_shrunk_to_kilobytes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Scale the banner radii and table reach to the 1 MiB fixture.

    On a real capture the copies are hundreds of megabytes apart and the 8 MiB
    banner window cannot see both; 64 KiB and 128 KiB keep that relation here.
    """
    monkeypatch.setattr(ksymtab, "_STRINGS_HINT_RADII", (64 << 10,))
    monkeypatch.setattr(ksymtab, "_TABLE_SEARCH_BACK", 128 << 10)


def _carve(
    path: Path, arch: ArchDefinition, delta: int | None, hint: int
) -> tuple[ksymtab.KsymtabFacts | None, str | None]:
    with MemoryDump(path) as dump:
        return carve_ksymtab(
            dump,
            arch,
            PakunodaConfig(),
            va_pa_delta=delta,
            banner_phys_hints=(hint,),
        )


@pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
class TestStaleBannerCopy:
    def test_a_hint_on_the_stale_copy_still_names_the_running_copys_exports(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        path, expected, delta = _write_two_copies(tmp_path, arch)
        facts, reason = _carve(path, arch, delta, _STALE_BANNER)
        assert reason is None
        assert facts is not None
        assert facts.table_start == _RUNNING_TABLE
        assert facts.layout == LAYOUT_PREL32_V3
        assert dict(facts.symbols) == expected

    def test_without_the_retry_the_same_dump_declines(
        self, tmp_path: Path, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The control: this fixture does reproduce the measured refusal."""
        monkeypatch.setattr(ksymtab, "_best_image_local_table", lambda *a, **k: None)
        path, _, delta = _write_two_copies(tmp_path, arch)
        facts, reason = _carve(path, arch, delta, _STALE_BANNER)
        assert facts is None
        assert reason == KSYMTAB_NO_TABLE_WARNING.format(ksymtab._MIN_RUN)

    def test_a_hint_on_the_running_copy_never_consults_the_retry(
        self, tmp_path: Path, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def must_not_run(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("retry consulted although a table was found")

        monkeypatch.setattr(ksymtab, "_best_image_local_table", must_not_run)
        path, expected, delta = _write_two_copies(tmp_path, arch)
        facts, reason = _carve(path, arch, delta, _RUNNING_BANNER)
        assert reason is None
        assert facts is not None
        assert dict(facts.symbols) == expected

    def test_a_blob_the_first_walk_tried_is_not_walked_again(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        path, _, delta = _write_two_copies(tmp_path, arch)
        with MemoryDump(path) as dump:
            tried = _rank_strings_blobs(dump, arch, (_RUNNING_BANNER,))
            assert [b.start for b in tried] == [_RUNNING_TABLE + _TABLE_TO_STRINGS]
            assert _best_image_local_table(dump, arch, tried, delta) is None


@pytest.mark.parametrize("arch", _ARCHES, ids=_ARCH_IDS)
class TestImageLocalRegions:
    def test_the_region_starts_where_the_delta_puts_the_image_floor(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        path, _, delta = _write_two_copies(tmp_path, arch)
        with MemoryDump(path) as dump:
            regions = _image_local_regions(dump, arch, delta)
        assert [(r.start, r.end) for r in regions] == [(_RUNNING_TABLE, _DUMP_SIZE)]

    def test_no_delta_means_no_region(self, tmp_path: Path, arch: ArchDefinition) -> None:
        path, _, _ = _write_two_copies(tmp_path, arch)
        with MemoryDump(path) as dump:
            assert _image_local_regions(dump, arch, None) == ()
            assert _best_image_local_table(dump, arch, (), None) is None

    def test_a_delta_placing_the_image_below_physical_zero_means_no_region(
        self, tmp_path: Path, arch: ArchDefinition
    ) -> None:
        path, _, _ = _write_two_copies(tmp_path, arch)
        with MemoryDump(path) as dump:
            assert _image_local_regions(dump, arch, image_va_floor(arch) + 1) == ()

    def test_an_unplaceable_width_means_no_region(
        self, tmp_path: Path, arch: ArchDefinition, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path, _, delta = _write_two_copies(tmp_path, arch)
        monkeypatch.setattr(type(arch), "kernel_image_va_range", lambda self, **_kwargs: None)
        with MemoryDump(path) as dump:
            assert _image_local_regions(dump, arch, delta) == ()
