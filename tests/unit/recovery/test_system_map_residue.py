"""Tests for the per-page-verified ``System.map`` residue carve.

Every fixture is a real headerless image on disk opened through `MemoryDump`,
so the sweep, the physical tiling and the page grouping are the production
ones. A "map" is built as the linker would write it -- sorted lines, one file
-- and then cut into 4 KiB slices exactly as a page cache holds it, so lines
straddle page edges the way they do in memory. The slices are scattered over
non-adjacent physical pages with hex-looking garbage between them.
"""

from __future__ import annotations

import random
from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.x86_32 import X86_32Arch
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import VOL3_REQUIRED_SYMBOLS
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.core.scan_result import ScanResult
from pakunoda.pipeline import PipelineResult
from pakunoda.pipeline_stages import merged_tiers
from pakunoda.pipeline_stages.keys import SYSTEM_MAP_RESIDUE_KEY
from pakunoda.recovery.system_map_residue import (
    PROVENANCE,
    TEXT_SECTION_MARKERS,
    CarvedLine,
    CarvedPage,
    Oracle,
    PageFrame,
    PageVerdict,
    ResidueResult,
    adopt_system_map_residue,
    agreement_with_table,
    carve_pages,
    carve_system_map_residue,
    is_compiler_local,
    judge_page,
    line_grammar,
    oracle_tables,
    residue_can_supply,
    va_prefix_needles,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pakunoda.arch.base import ArchDefinition

PAGE = 4096
TEXT_BASE_64 = 0xFFFFFFFF81000000
DATA_BASE_64 = 0xFFFFFFFF82000000
TEXT_BASE_32 = 0xC1000000
DATA_BASE_32 = 0xC2000000
SHIFT = 0x1B600000


# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------


def _build(text_base: int, data_base: int, *, skew: int = 0) -> list[tuple[int, str, str]]:
    """A sorted symbol table: 400 global text, 600 data, 200 bss lines.

    *skew* moves every address, which is what another build of the same
    source looks like.
    """
    entries = [(text_base + skew + i * 0x40, "T", f"func_{i:04d}") for i in range(400)]
    entries += [(data_base + skew + i * 0x40, "d", f"data_{i:04d}") for i in range(600)]
    entries += [(data_base + skew + 0x100000 + i * 0x40, "B", f"bss_{i:04d}") for i in range(200)]
    return entries


def _map_text(entries: list[tuple[int, str, str]], width: int) -> bytes:
    return b"".join(f"{a:0{width}x} {t} {n}\n".encode() for a, t, n in entries)


def _file_pages(text: bytes) -> list[bytes]:
    pages = [text[i : i + PAGE] for i in range(0, len(text), PAGE)]
    return [page.ljust(PAGE, b"\0") for page in pages]


def _garbage_page(seed: int, width: int) -> bytes:
    """Hex-looking text that is not a symbol table: wrong widths, no type letter."""
    rng = random.Random(seed)
    lines = [f"ffffffff{rng.getrandbits(36):x}  {rng.getrandbits(16):x}\n" for _ in range(200)]
    lines[::2] = [f"\n{'f' * width}{rng.getrandbits(8):x} X\n" for _ in lines[::2]]
    return "".join(lines).encode()[:PAGE].ljust(PAGE, b"\0")


def _image(tmp_path: Path, pages: list[bytes], seed: int = 1) -> Path:
    """Scatter *pages* over an image, one zero or garbage page between each."""
    order = list(range(len(pages)))
    random.Random(seed).shuffle(order)
    blob = bytearray(PAGE * 2)
    for slot, index in enumerate(order):
        blob += _garbage_page(slot, 16) if slot % 3 == 0 else bytes(PAGE)
        blob += pages[index]
    blob += bytes(PAGE * 2)
    path = tmp_path / "image.raw"
    path.write_bytes(bytes(blob))
    return path


def _tables(entries: list[tuple[int, str, str]]) -> tuple[dict[str, int], dict[str, int]]:
    text = {n: a for a, t, n in entries if t == "T"}
    data = {n: a for a, t, n in entries if t != "T"}
    return text, data


def _anchors(data: dict[str, int], names: list[str]) -> dict[str, int]:
    return {name: data[name] for name in names}


def _carve(
    path: Path, arch: ArchDefinition, text: dict[str, int], anchors: dict[str, int], shift: int = 0
) -> ResidueResult:
    with MemoryDump(path) as dump:
        return carve_system_map_residue(
            dump,
            arch,
            text_table=text,
            anchors=anchors,
            kaslr_shift=shift,
        )


#: Anchors spread so every data/bss page is bracketed: one low, one at the top.
SPREAD = ["data_0000", "bss_0199"]


# ---------------------------------------------------------------------------
# Grammar and prefilter
# ---------------------------------------------------------------------------


class TestGrammar:
    def test_line_requires_newline_terminator(self) -> None:
        grammar = line_grammar(16)
        assert grammar.findall(b"ffffffff81000000 T _stext\n")
        assert not grammar.findall(b"ffffffff81000000 T _ste")

    def test_width_is_exact(self) -> None:
        assert not line_grammar(16).findall(b"fffffff81000000 T x\n")
        assert line_grammar(8).findall(b"c1000000 T x\n")

    def test_module_suffix_lines_are_ignored(self) -> None:
        assert not line_grammar(16).findall(b"ffffffffc0001000 t foo\t[mod]\n")

    def test_needles_x86_64_use_image_prefix(self) -> None:
        assert va_prefix_needles(X86_64Arch()) == (b"\nffffffff",)

    def test_needles_i386_enumerate_first_digits(self) -> None:
        assert va_prefix_needles(X86_32Arch()) == (b"\nc", b"\nd", b"\ne", b"\nf")

    def test_compiler_local_names(self) -> None:
        assert is_compiler_local("lock.1")
        assert is_compiler_local("CSWTCH.124")
        assert not is_compiler_local("super_blocks")


# ---------------------------------------------------------------------------
# Page judgement
# ---------------------------------------------------------------------------


def _page(lines: list[tuple[int, str, str]]) -> CarvedPage:
    return CarvedPage(phys=0, lines=tuple(CarvedLine(a, t, n) for a, t, n in lines))


class TestJudgePage:
    def test_text_page_validates_in_link_frame(self) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, _ = _tables(entries)
        judged = judge_page(_page(entries[:20]), Oracle(text, {}, SHIFT))
        assert judged.verdict is PageVerdict.VALIDATED_TEXT
        assert judged.frame is PageFrame.LINK

    def test_text_page_validates_in_live_frame(self) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, _ = _tables(entries)
        live = [(a + SHIFT, t, n) for a, t, n in entries[:20]]
        judged = judge_page(_page(live), Oracle(text, {}, SHIFT))
        assert judged.frame is PageFrame.LIVE

    def test_other_build_text_is_rejected(self) -> None:
        text, _ = _tables(_build(TEXT_BASE_64, DATA_BASE_64))
        other = _build(TEXT_BASE_64, DATA_BASE_64, skew=0x2000)[:20]
        assert judge_page(_page(other), Oracle(text, {}, 0)).verdict is PageVerdict.OTHER_BUILD

    def test_two_anchors_validate_a_data_page(self) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, data = _tables(entries)
        oracle = Oracle(text, _anchors(data, ["data_0001", "data_0002"]), 0)
        judged = judge_page(_page(entries[400:450]), oracle)
        assert judged.verdict is PageVerdict.VALIDATED_ANCHOR

    def test_one_contradicting_anchor_rejects_a_data_page(self) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, data = _tables(entries)
        anchors = _anchors(data, ["data_0001", "data_0002"]) | {"data_0003": 0xFFFFFFFF8F000000}
        judged = judge_page(_page(entries[400:450]), Oracle(text, anchors, 0))
        assert judged.verdict is PageVerdict.OTHER_BUILD

    def test_unknown_data_page_is_unjudged(self) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, _ = _tables(entries)
        assert judge_page(_page(entries[400:450]), Oracle(text, {}, 0)).verdict is (
            PageVerdict.UNJUDGED
        )


# ---------------------------------------------------------------------------
# Whole-image carve
# ---------------------------------------------------------------------------


class TestCarve:
    def test_scattered_map_supplies_every_data_symbol(self, tmp_path: Path) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, data = _tables(entries)
        path = _image(tmp_path, _file_pages(_map_text(entries, 16)))
        result = _carve(path, X86_64Arch(), text, _anchors(data, SPREAD))
        offered = {name: address for name, (address, _) in result.symbols.items()}
        # Lines cut by a page edge are lost; nothing else is, and nothing is wrong.
        assert len(offered) >= len(data) - 20
        assert all(data[name] == address for name, address in offered.items())
        assert result.report["pages"]["other_build"] == 0

    def test_text_lines_are_never_offered(self, tmp_path: Path) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, data = _tables(entries)
        path = _image(tmp_path, _file_pages(_map_text(entries, 16)))
        result = _carve(path, X86_64Arch(), text, _anchors(data, SPREAD))
        assert not set(result.symbols) & set(text)

    def test_garbage_only_image_yields_nothing(self, tmp_path: Path) -> None:
        path = _image(tmp_path, [_garbage_page(seed, 16) for seed in range(8)])
        result = _carve(path, X86_64Arch(), {"f": TEXT_BASE_64}, {})
        assert result.symbols == {}

    def test_unbracketed_data_pages_are_refused(self, tmp_path: Path) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, _ = _tables(entries)
        path = _image(tmp_path, _file_pages(_map_text(entries, 16)))
        # No anchor above .data: nothing brackets those pages from above, so
        # only the page straddling the text/data seam (text-validated) offers.
        result = _carve(path, X86_64Arch(), text, {})
        assert len(result.symbols) < len(text) // 2
        assert result.report["data_only_pages_refused"] > 0

    def test_older_build_is_excluded_and_withholds_data_only_pages(
        self,
        tmp_path: Path,
    ) -> None:
        current = _build(TEXT_BASE_64, DATA_BASE_64)
        older = _build(TEXT_BASE_64, DATA_BASE_64, skew=0x3000)
        text, data = _tables(current)
        anchor_names = [f"data_{i:04d}" for i in range(0, 600, 7)] + ["bss_0199"]
        pages = _file_pages(_map_text(current, 16)) + _file_pages(_map_text(older, 16))
        result = _carve(_image(tmp_path, pages), X86_64Arch(), text, _anchors(data, anchor_names))
        offered = {name: address for name, (address, _) in result.symbols.items()}
        assert result.report["pages"]["other_build"] > 0
        assert result.report["data_only_withheld_other_build"] > 0
        assert offered, "anchor-validated pages still supply symbols"
        assert all(data[name] == address for name, address in offered.items())

    def test_conflicting_copies_refuse_the_name(self, tmp_path: Path) -> None:
        current = _build(TEXT_BASE_64, DATA_BASE_64)
        text, data = _tables(current)
        # A data-only stray page (no text, so no other-build evidence) that
        # places data_0100 elsewhere -- with a name that lands between ours.
        base = data["data_0099"]
        stray = [(base + 8, "d", "data_0100")]
        stray += [(base + 9 + i, "d", f"zz_{i}") for i in range(30)]
        stray_page = _map_text(stray, 16).ljust(PAGE, b"\0")
        pages = [*_file_pages(_map_text(current, 16)), stray_page]
        result = _carve(_image(tmp_path, pages), X86_64Arch(), text, _anchors(data, SPREAD))
        assert "data_0100" not in result.symbols
        assert result.report["names_refused_conflict"] >= 1

    def test_duplicate_local_name_within_one_map_is_refused(self, tmp_path: Path) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        entries[500] = (entries[500][0], "d", "lock")
        entries[900] = (entries[900][0], "b", "lock")
        text, data = _tables(entries)
        anchors = {n: data[n] for n in SPREAD}
        result = _carve(
            _image(tmp_path, _file_pages(_map_text(entries, 16))), X86_64Arch(), text, anchors
        )
        assert "lock" not in result.symbols

    def test_data_name_shadowing_a_function_is_refused(self, tmp_path: Path) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        entries[450] = (entries[450][0], "d", "func_0003")
        text, data = _tables(entries)
        result = _carve(
            _image(tmp_path, _file_pages(_map_text(entries, 16))),
            X86_64Arch(),
            text,
            _anchors(data, SPREAD),
        )
        assert "func_0003" not in result.symbols
        assert result.report["names_refused_text_collision"] == 1

    def test_32_bit_map(self, tmp_path: Path) -> None:
        entries = _build(TEXT_BASE_32, DATA_BASE_32)
        text, data = _tables(entries)
        path = _image(tmp_path, _file_pages(_map_text(entries, 8)))
        result = _carve(path, X86_32Arch(), text, _anchors(data, SPREAD))
        offered = {name: address for name, (address, _) in result.symbols.items()}
        assert len(offered) >= len(data) - 20
        assert all(data[name] == address for name, address in offered.items())

    def test_live_frame_residue_is_deshifted(self, tmp_path: Path) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, data = _tables(entries)
        live = [(a + SHIFT, t, n) for a, t, n in entries]
        path = _image(tmp_path, _file_pages(_map_text(live, 16)))
        result = _carve(path, X86_64Arch(), text, _anchors(data, SPREAD), shift=SHIFT)
        offered = {name: address for name, (address, _) in result.symbols.items()}
        assert len(offered) >= len(data) - 20
        assert all(data[name] == address for name, address in offered.items())
        assert result.report["pages"]["validated_live_frame"] > 0
        assert result.report["pages"]["validated_link_frame"] == 0

    def test_budget_truncates_and_says_so(self, tmp_path: Path) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        path = _image(tmp_path, _file_pages(_map_text(entries, 16)))
        with MemoryDump(path) as dump:
            _, stats = carve_pages(dump, X86_64Arch(), budget_s=-1.0)
        assert stats["truncated_by_budget"] is True


# ---------------------------------------------------------------------------
# Pipeline adoption helpers
# ---------------------------------------------------------------------------


class TestAdoption:
    def test_oracle_tables_split_and_exclude(self) -> None:
        symbols = {"f": TEXT_BASE_64, "d": DATA_BASE_64, "pcpu": 0x1000, "sm": DATA_BASE_64 + 8}
        text, anchors = oracle_tables(symbols, {"f": "T"}, X86_64Arch(), exclude=["sm"])
        assert text == {"f": TEXT_BASE_64}
        assert anchors == {"d": DATA_BASE_64}

    def test_agreement_with_table(self) -> None:
        record = agreement_with_table({"a": 1, "b": 2, "c": 3}, {"a": 1, "b": 5})
        assert record["compared"] == 2
        assert record["agreed"] == 1
        assert record["disagreement_sample"][0].startswith("b:")

    def test_adopt_fills_gaps_only(self, tmp_path: Path) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, data = _tables(entries)
        symbols = {**text, **_anchors(data, SPREAD), "data_0005": 0xDEAD}
        types = dict.fromkeys(text, "T")
        path = _image(tmp_path, _file_pages(_map_text(entries, 16)))
        with MemoryDump(path) as dump:
            record = adopt_system_map_residue(
                dump,
                X86_64Arch(),
                symbols,
                symbol_types=types,
                kaslr_shift=0,
            )
        assert record["provenance"] == PROVENANCE
        assert symbols["data_0005"] == 0xDEAD
        assert "data_0005" not in record["symbols"]
        assert symbols["data_0300"] == data["data_0300"]


@pytest.mark.parametrize("width", [8, 16])
def test_grammar_rejects_uppercase_hex(width: int) -> None:
    assert not line_grammar(width).findall(f"{'F' * width} T x\n".encode())


# ---------------------------------------------------------------------------
# Pipeline hook: demand gate and provenance record
# ---------------------------------------------------------------------------


def _scan_result(types: dict[str, str]) -> ScanResult:
    return ScanResult(
        offset=0,
        scanner_name="kallsyms",
        confidence=1.0,
        evidence=(),
        artifact_type="kallsyms",
        metadata={"symbol_types": types},
    )


def _all_required(base: int) -> dict[str, int]:
    return {name: base + i * 8 for i, name in enumerate(VOL3_REQUIRED_SYMBOLS)}


class TestPipelineHook:
    def test_skipped_when_nothing_is_missing(self, tmp_path: Path) -> None:
        path = _image(tmp_path, [bytes(PAGE)])
        symbols = _all_required(DATA_BASE_64 + 0x800000)
        result = PipelineResult()
        with MemoryDump(path) as dump:
            merged_tiers._merge_system_map_residue(
                result,
                dump,
                X86_64Arch(),
                PakunodaConfig(),
                symbols,
                [],
                0,
            )
        assert SYSTEM_MAP_RESIDUE_KEY not in result.metadata

    def test_skipped_when_only_text_markers_are_missing(self, tmp_path: Path) -> None:
        """``_text`` missing alone (debian-12 arm64) must not buy a carve.

        The residue offers data lines only, so it can never answer a text
        section marker; opening the gate for one cost 5.2 s per run.
        """
        path = _image(tmp_path, [bytes(PAGE)])
        symbols = _all_required(DATA_BASE_64 + 0x800000)
        for marker in TEXT_SECTION_MARKERS:
            symbols.pop(marker, None)
        result = PipelineResult()
        with MemoryDump(path) as dump:
            merged_tiers._merge_system_map_residue(
                result,
                dump,
                X86_64Arch(),
                PakunodaConfig(),
                symbols,
                [],
                0,
            )
        assert SYSTEM_MAP_RESIDUE_KEY not in result.metadata

    def test_residue_can_supply_drops_only_text_markers(self) -> None:
        assert residue_can_supply(["_text", "init_task", "_etext", "_stext"]) == [
            "init_task",
        ]

    def test_runs_and_records_when_required_symbols_are_missing(
        self,
        tmp_path: Path,
    ) -> None:
        entries = _build(TEXT_BASE_64, DATA_BASE_64)
        text, data = _tables(entries)
        symbols = {**text, **_anchors(data, SPREAD)}
        path = _image(tmp_path, _file_pages(_map_text(entries, 16)))
        result = PipelineResult()
        with MemoryDump(path) as dump:
            merged_tiers._merge_system_map_residue(
                result,
                dump,
                X86_64Arch(),
                PakunodaConfig(),
                symbols,
                [_scan_result(dict.fromkeys(text, "T"))],
                0,
            )
        record = result.metadata[SYSTEM_MAP_RESIDUE_KEY]
        assert record["forced_by_verify"] is False
        assert record["missing_before"]
        assert symbols["data_0300"] == data["data_0300"]
        assert "data_0300" in record["symbols"]

    def test_verify_forces_the_tier(self, tmp_path: Path) -> None:
        path = _image(tmp_path, [bytes(PAGE)])
        symbols = _all_required(DATA_BASE_64 + 0x800000)
        result = PipelineResult()
        with MemoryDump(path) as dump:
            merged_tiers._merge_system_map_residue(
                result,
                dump,
                X86_64Arch(),
                PakunodaConfig(verify_data_symbol_recovery=True),
                symbols,
                [],
                0,
            )
        assert result.metadata[SYSTEM_MAP_RESIDUE_KEY]["forced_by_verify"] is True
