"""Naming a ``__ksymtab`` an earlier carve located without a delta.

The no-BTF branch carves before it merges the vmcoreinfo note, so on a PREL32
kernel the table is located and named nowhere. `name_located_ksymtab` names it
once a delta exists, without re-sweeping the dump for strings blobs: the
recorded blob is rebuilt from its own start and the table re-located against
it alone. The property pinned here is that this gives exactly what a carve
handed the delta from the start gives, and that it declines rather than
substitutes when the recorded blob will not rebuild.
"""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.aarch64 import AArch64Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.recovery.ksymtab import (
    _MIN_RUN,
    KSYMTAB_BLOB_MOVED_WARNING,
    KSYMTAB_NO_TABLE_WARNING,
    LAYOUT_PREL32_V2,
    LAYOUT_PREL32_V3,
    KsymtabFacts,
    _rebuilt_blob,
    carve_ksymtab,
    name_located_ksymtab,
)
from tests.unit.recovery.test_ksymtab import _build, _write_dump

if TYPE_CHECKING:
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition

_ARCHES = [X86_64Arch(), AArch64Arch()]
_PREL32 = [LAYOUT_PREL32_V2, LAYOUT_PREL32_V3]


def _locate_then_name(
    dump: MemoryDump, arch: ArchDefinition, delta: int
) -> tuple[KsymtabFacts, tuple[KsymtabFacts | None, str | None]]:
    located, _ = carve_ksymtab(dump, arch, PakunodaConfig(), va_pa_delta=None)
    assert located is not None
    return located, name_located_ksymtab(
        dump,
        arch,
        PakunodaConfig(),
        located,
        va_pa_delta=delta,
        kaslr_shift=None,
        va_bits=None,
        version_hint=None,
    )


class TestNameLocatedKsymtab:
    @pytest.mark.parametrize("arch", _ARCHES, ids=["x86_64", "aarch64"])
    @pytest.mark.parametrize("layout", _PREL32)
    def test_late_naming_equals_a_carve_handed_the_delta(
        self, tmp_path: Path, arch: ArchDefinition, layout: str
    ) -> None:
        built = _build(layout, arch, n=12)
        with MemoryDump(_write_dump(tmp_path, built.patches)) as dump:
            located, (named, reason) = _locate_then_name(dump, arch, built.delta)
            direct, _ = carve_ksymtab(dump, arch, PakunodaConfig(), va_pa_delta=built.delta)
        assert located.symbols == {}
        assert reason is None
        assert named is not None
        assert dict(named.symbols) == built.expected
        assert named.va_pa_delta == built.delta
        assert named == direct

    def test_a_blob_that_no_longer_rebuilds_is_declined(self, tmp_path: Path) -> None:
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V3, arch, n=12)
        with MemoryDump(_write_dump(tmp_path, built.patches)) as dump:
            located, _ = carve_ksymtab(dump, arch, PakunodaConfig(), va_pa_delta=None)
            assert located is not None
            moved = replace(located, strings_end=located.strings_end - 8)
            named, reason = name_located_ksymtab(
                dump,
                arch,
                PakunodaConfig(),
                moved,
                va_pa_delta=built.delta,
                kaslr_shift=None,
                va_bits=None,
                version_hint=None,
            )
        assert named is None
        assert reason == KSYMTAB_BLOB_MOVED_WARNING.format(located.strings_start)

    def test_a_delta_that_places_no_export_in_the_image_finds_no_table(
        self, tmp_path: Path
    ) -> None:
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V3, arch, n=12)
        with MemoryDump(_write_dump(tmp_path, built.patches)) as dump:
            _, (named, reason) = _locate_then_name(dump, arch, 0x1000)
        assert named is None
        assert reason == KSYMTAB_NO_TABLE_WARNING.format(_MIN_RUN)


class TestRebuiltBlob:
    def test_the_recorded_blob_rebuilds_to_its_extent(self, tmp_path: Path) -> None:
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V3, arch, n=12)
        with MemoryDump(_write_dump(tmp_path, built.patches)) as dump:
            located, _ = carve_ksymtab(dump, arch, PakunodaConfig(), va_pa_delta=None)
            assert located is not None
            blob = _rebuilt_blob(dump, located)
        assert blob is not None
        assert (blob.start, blob.end) == (located.strings_start, located.strings_end)

    def test_a_blob_at_offset_zero_has_no_framing_nul_and_is_refused(self, tmp_path: Path) -> None:
        arch = X86_64Arch()
        built = _build(LAYOUT_PREL32_V3, arch, n=12)
        with MemoryDump(_write_dump(tmp_path, built.patches)) as dump:
            located, _ = carve_ksymtab(dump, arch, PakunodaConfig(), va_pa_delta=None)
            assert located is not None
            assert _rebuilt_blob(dump, replace(located, strings_start=0)) is None
