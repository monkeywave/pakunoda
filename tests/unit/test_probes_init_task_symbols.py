"""`probes.find_init_task` symbol-first / ranked placement and `best_banner` agreement ranking.

The image is a synthetic raw file: two identical banner copies (one real, one
decoy), a swapper-comm ``init_task`` with self-base pointers at the real
delta, and the release string where ``init_uts_ns`` points.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING

import pytest

from pakunoda import probes
from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.vmcoreinfo import RunningKernelNote
from pakunoda.init_task import InitTaskCandidate, trusted_candidate
from pakunoda.paging_root import PagingResult
from pakunoda.scanners.linux_banner_scanner import (
    SELECTED_BY_AGREEMENT,
    SELECTED_BY_RANK,
    banner_agreements,
    best_banner,
)

if TYPE_CHECKING:
    from pathlib import Path

DELTA = 0xFFFF_FFFF_8000_0000
REAL_BANNER, DECOY_BANNER = 0x20000, 0x30000
INIT_PHYS, UTS_PHYS = 0x10000, 0x18000
BANNER = b"Linux version 6.1.0-test (builder@host) #1 SMP Mon Jan 1 00:00:00 UTC 2024\n\x00"
SYMBOLS = {
    "linux_banner": DELTA + REAL_BANNER,
    "init_task": DELTA + INIT_PHYS,
    "init_uts_ns": DELTA + UTS_PHYS,
}


EXTERNAL_REF_PHYS = 0x28000  # outside the struct's 16 KiB, inside the narrowed read window
TABLES_PHYS = 0x38000  # PML4, PDPT, PD: three free pages


def _map_2mib(data: bytearray, va: int, phys: int) -> None:
    """Map the 2 MiB page at *va* to *phys* in a real 4-level x86_64 table at `TABLES_PHYS`."""
    pml4, pdpt, pd = (TABLES_PHYS + i * 0x1000 for i in range(3))
    indices = ((va >> 39) & 511, (va >> 30) & 511, (va >> 21) & 511)
    for table, index, entry in zip(
        (pml4, pdpt, pd), indices, (pdpt | 1, pd | 1, phys | 0x83), strict=True
    ):
        data[table + 8 * index : table + 8 * index + 8] = struct.pack("<Q", entry)


def _image(
    tmp_path: Path,
    *,
    self_ptrs: int = 3,
    swapper: bool = True,
    external_refs: int = 1,
    linear_map_delta: int | None = None,
) -> Path:
    data = bytearray(0x40000)
    va = DELTA + INIT_PHYS
    if swapper:
        data[INIT_PHYS + 0x600 : INIT_PHYS + 0x60A] = b"swapper/0\x00"
    for i in range(self_ptrs):
        data[INIT_PHYS + 0x20 + 8 * i : INIT_PHYS + 0x28 + 8 * i] = struct.pack("<Q", va)
    data[UTS_PHYS : UTS_PHYS + 16] = b"6.1.0-test\x00"
    for i in range(external_refs):
        data[EXTERNAL_REF_PHYS + 8 * i : EXTERNAL_REF_PHYS + 8 * i + 8] = struct.pack("<Q", va)
    if linear_map_delta is not None:
        _map_2mib(data, linear_map_delta, 0)
    for at in (REAL_BANNER, DECOY_BANNER):
        data[at : at + len(BANNER)] = BANNER
    path = tmp_path / "img.raw"
    path.write_bytes(bytes(data))
    return path


@pytest.fixture
def dump(tmp_path: Path):  # type: ignore[no-untyped-def]
    with probes.open_dump(_image(tmp_path)) as d:
        yield d


def test_symbol_first_with_decoy_banner_copy(dump) -> None:  # type: ignore[no-untyped-def]
    result = probes.find_init_task(dump, "x86_64", runtime_symbols=SYMBOLS)
    assert result is not None
    assert (result.phys, result.va_to_pa_delta) == (INIT_PHYS, DELTA)
    assert result.verified and result.source == "kallsyms"
    assert result.va == DELTA + INIT_PHYS
    assert "self_base_ptrs=3" in result.checks
    assert any(c.startswith("comm==") for c in result.checks)


def test_decoy_delta_alone_is_rejected(tmp_path: Path) -> None:
    # linux_banner VA points at the decoy copy only: its delta places init_task
    # at a base with no swapper comm, so symbol-first must not claim it.
    symbols = {**SYMBOLS, "linux_banner": DELTA + DECOY_BANNER}
    with probes.open_dump(_image(tmp_path)) as d:
        offsets = {b.offset for b in probes.scan_banners(d)}
        assert offsets == {REAL_BANNER, DECOY_BANNER}
        result = probes.find_init_task(d, "x86_64", runtime_symbols=symbols)
    assert result is not None
    assert result.verified and result.phys == INIT_PHYS


def test_vmcoreinfo_only_symbol(dump) -> None:  # type: ignore[no-untyped-def]
    note = RunningKernelNote(
        osrelease="6.1.0-test",
        kernel_offset=0,
        symbols={"init_task": DELTA + INIT_PHYS},
        note_phys=0,
        numbers={"phys_base": 0},
    )
    result = probes.find_init_task(dump, "x86_64", vmcoreinfo=note)
    assert result is not None
    assert result.source == "vmcoreinfo" and result.verified and result.phys == INIT_PHYS


def test_symbol_without_self_pointers_is_not_verified(tmp_path: Path) -> None:
    with probes.open_dump(_image(tmp_path, self_ptrs=1)) as d:
        arch = X86_64Arch()
        checks = probes._struct_evidence(d, arch, INIT_PHYS, DELTA + INIT_PHYS)
    assert not probes._is_verified_base(checks)


def _cand(
    phys: int,
    score: float,
    checks: tuple[str, ...] = (),
    *,
    trusted: bool = False,
    delta: int = DELTA,
) -> InitTaskCandidate:
    return InitTaskCandidate(
        phys, delta + phys, score, "self_reference", checks, trusted=trusted, external_refs=1
    )


def test_no_symbols_uses_rank(dump, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    ranked = (_cand(INIT_PHYS, 4.0, ("self_base_ptrs=4",), trusted=True),)
    monkeypatch.setattr(probes, "rank_init_task_bases", lambda *a, **k: ranked)
    result = probes.find_init_task(dump, "x86_64")
    assert result is not None
    assert result.phys == INIT_PHYS and result.verified
    assert result.source == "self_reference" and result.candidates == ranked


def test_two_copies_page_table_maps_wins(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    # Two trusted kernel copies with DIFFERENT deltas tie on external refs. The
    # real page tables (a real walk over the image's own table) map only one.
    other = DELTA + 0x20_0000
    ranked = (_cand(0x11000, 4.0, trusted=True, delta=other), _cand(INIT_PHYS, 4.0, trusted=True))
    monkeypatch.setattr(probes, "rank_init_task_bases", lambda *a, **k: ranked)
    root = PagingResult(TABLES_PHYS, 4, 48, 4096, "symbols:init_top_pgt", "caller", True)
    with probes.open_dump(_image(tmp_path, linear_map_delta=DELTA)) as d:
        result = probes.find_init_task(d, "x86_64", page_table_root=root)
    assert result is not None
    assert result.phys == INIT_PHYS and result.verified
    assert "page_table_maps" in result.checks + result.candidates[0].checks
    assert [c.phys for c in result.candidates] == [INIT_PHYS, 0x11000]


def test_tied_untrusted_candidates_are_unverified(dump, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(probes, "_root_without_init_task", lambda *a, **k: None)
    tied = (_cand(INIT_PHYS, 4.0), _cand(0x11000, 4.0))
    monkeypatch.setattr(probes, "rank_init_task_bases", lambda *a, **k: tied)
    result = probes.find_init_task(dump, "x86_64")
    assert result is not None and not result.verified and len(result.candidates) == 2


def test_low_score_is_unverified(dump, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(probes, "rank_init_task_bases", lambda *a, **k: (_cand(INIT_PHYS, 1.0),))
    result = probes.find_init_task(dump, "x86_64")
    assert result is not None and not result.verified


def test_nothing_ranked_falls_back_to_legacy_sweep(dump, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(probes, "rank_init_task_bases", lambda *a, **k: ())
    monkeypatch.setattr(probes, "synthesize_init_task_va", lambda *a, **k: None)
    assert probes.find_init_task(dump, "x86_64") is None


def test_one_decision_rule_trusted_candidate() -> None:
    assert trusted_candidate((_cand(1, 3.0, trusted=True),)) is not None
    assert trusted_candidate((_cand(1, 9.0), _cand(2, 9.0))) is None  # untrusted, however high
    assert trusted_candidate(()) is None


def test_runtime_init_task_va_prefers_kallsyms() -> None:
    note = probes._NoteView({}, {"init_task": 7}, None)
    assert probes._runtime_init_task_va({"init_task": 5}, note) == (5, "kallsyms")
    assert probes._runtime_init_task_va(None, note) == (7, "vmcoreinfo")
    assert probes._runtime_init_task_va(None, probes._NO_NOTE) is None


class TestBestBannerAgreement:
    def test_agreement_picks_copy_whose_delta_reads_back(self, dump) -> None:  # type: ignore[no-untyped-def]
        chosen = best_banner(dump, symbols=SYMBOLS)
        assert chosen is not None and chosen.offset == REAL_BANNER
        assert chosen.metadata["selected_by"] == SELECTED_BY_AGREEMENT
        assert set(chosen.metadata["agreements"]) == {"init_task:swapper", "init_uts_ns:release"}

    def test_decoy_symbols_pick_decoy_only_if_it_agrees(self, dump) -> None:  # type: ignore[no-untyped-def]
        # linux_banner at the decoy VA: the decoy's own delta puts init_task at
        # 0x20000 (no swapper); the real copy's delta (DELTA-0x10000+...) misses too.
        symbols = {**SYMBOLS, "linux_banner": DELTA + REAL_BANNER}
        copies = probes.scan_banners(dump)
        counts = {c.offset: len(banner_agreements(dump, c, symbols)) for c in copies}
        assert counts[REAL_BANNER] == 2 and counts[DECOY_BANNER] == 0

    def test_without_symbols_rank_rule_and_metadata(self, dump) -> None:  # type: ignore[no-untyped-def]
        chosen = best_banner(dump)
        assert chosen is not None
        assert chosen.metadata["selected_by"] == SELECTED_BY_RANK
        assert chosen.offset == probes.scan_banners(dump)[0].offset

    def test_symbols_without_linux_banner_use_rank(self, dump) -> None:  # type: ignore[no-untyped-def]
        chosen = best_banner(dump, symbols={"init_task": 1})
        assert chosen is not None and chosen.metadata["selected_by"] == SELECTED_BY_RANK

    def test_no_banner_is_none(self, tmp_path: Path) -> None:
        path = tmp_path / "empty.raw"
        path.write_bytes(b"\x00" * 4096)
        with probes.open_dump(path) as d:
            assert best_banner(d, symbols=SYMBOLS) is None


def test_misaligned_banner_delta_is_no_agreement(dump) -> None:  # type: ignore[no-untyped-def]
    symbols = {**SYMBOLS, "linux_banner": DELTA + REAL_BANNER + 0x300}
    assert all(not banner_agreements(dump, c, symbols) for c in probes.scan_banners(dump))
    chosen = best_banner(dump, symbols=symbols)
    assert chosen is not None
    assert chosen.metadata["selected_by"] == SELECTED_BY_RANK
    assert chosen.metadata["agreements"] == ()


def test_misaligned_deltas_are_never_tried(dump) -> None:  # type: ignore[no-untyped-def]
    arch = X86_64Arch()
    note = probes._NoteView({}, {}, None)
    tables = [{"linux_banner": DELTA + REAL_BANNER + 0x300}]
    assert probes._symbol_delta_candidates(dump, arch, tables, note) == []
    tables = [{"linux_banner": DELTA + REAL_BANNER}]
    assert DELTA in probes._symbol_delta_candidates(dump, arch, tables, note)


# --- acceptance hierarchy: verified only via page tables (a) or exact agreement (b) ---

PAGE = 0x1000
INIT_VA = DELTA + INIT_PHYS


def _only_deltas(monkeypatch, *deltas: int) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(probes, "_symbol_delta_candidates", lambda *a, **k: list(deltas))
    monkeypatch.setattr(probes, "_voted_delta", lambda *a, **k: None)


def _blind_rank_finds_true_base(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Delta-less ranking finds the true base; ranking at a fixed delta stays real."""
    real = probes.rank_init_task_bases
    found = (_cand(INIT_PHYS, 4.0, ("self_base_ptrs=4",), trusted=True),)

    def rank(d, a, *, delta=None, **kw):  # type: ignore[no-untyped-def]
        return found if delta is None else real(d, a, delta=delta, **kw)

    monkeypatch.setattr(probes, "rank_init_task_bases", rank)


def _root(verified: bool = True) -> PagingResult:
    return PagingResult(0x1000, 4, 48, 4096, "symbols:init_top_pgt", "caller", verified)


def test_exact_agreement_marks_symbol_result(dump) -> None:  # type: ignore[no-untyped-def]
    result = probes.find_init_task(dump, "x86_64", runtime_symbols=SYMBOLS)
    assert result is not None and result.verified
    assert probes.CHECK_SELF_REFERENCE_AGREES in result.checks
    assert probes.CHECK_PAGE_TABLE_MAPS not in result.checks


def test_agrees_exactly_accepts_true_delta_rejects_page_shift(dump) -> None:  # type: ignore[no-untyped-def]
    arch = X86_64Arch()
    assert probes._agrees_exactly(dump, arch, INIT_VA, DELTA)
    assert not probes._agrees_exactly(dump, arch, INIT_VA, DELTA + PAGE)
    assert not probes._agrees_exactly(dump, arch, INIT_VA, DELTA - PAGE)


def test_page_shifted_delta_reads_back_but_is_not_exact(dump) -> None:  # type: ignore[no-untyped-def]
    arch = X86_64Arch()
    shifted = DELTA + PAGE
    weak = probes._placed_by_symbol(dump, arch, INIT_VA, [shifted])
    assert weak is not None and weak[0] == shifted  # the old rule would have verified this
    assert probes._placed_by_symbol(dump, arch, INIT_VA, [shifted], exact=True) is None


def test_page_shifted_delta_never_verifies_symbol_first(dump, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _only_deltas(monkeypatch, DELTA + PAGE)
    placed = probes._symbol_first(dump, X86_64Arch(), 0, SYMBOLS, probes._NO_NOTE)
    assert placed is not None and not placed.verified
    assert placed.phys == INIT_PHYS - PAGE
    assert probes.CHECK_SELF_REFERENCE_AGREES not in placed.checks


def test_page_shifted_delta_is_flagged_when_nothing_else_verifies(dump, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _only_deltas(monkeypatch, DELTA + PAGE)
    monkeypatch.setattr(probes, "rank_init_task_bases", lambda *a, **k: ())
    result = probes.find_init_task(dump, "x86_64", runtime_symbols=SYMBOLS)
    assert result is not None and not result.verified
    assert result.phys == INIT_PHYS - PAGE and result.source == "kallsyms"


def test_page_shifted_delta_yields_to_the_ranked_true_base(dump, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _only_deltas(monkeypatch, DELTA + PAGE)
    _blind_rank_finds_true_base(monkeypatch)
    result = probes.find_init_task(dump, "x86_64", runtime_symbols=SYMBOLS)
    assert result is not None and result.verified
    assert result.phys == INIT_PHYS and result.source == "self_reference"


def test_page_tables_place_init_task_without_a_delta(dump, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _only_deltas(monkeypatch)
    monkeypatch.setattr(probes, "_walk_va", lambda d, a, r, va: INIT_PHYS)
    result = probes.find_init_task(dump, "x86_64", runtime_symbols=SYMBOLS, page_table_root=_root())
    assert result is not None and result.verified and result.source == "kallsyms"
    assert (result.phys, result.va_to_pa_delta) == (INIT_PHYS, DELTA)
    assert probes.CHECK_PAGE_TABLE_MAPS in result.checks


def test_page_tables_mapping_a_non_task_head_do_not_verify(dump, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    _only_deltas(monkeypatch)
    monkeypatch.setattr(probes, "_walk_va", lambda d, a, r, va: DECOY_BANNER)
    arch = X86_64Arch()
    assert probes._placed_by_page_tables(dump, arch, _root(), INIT_VA) is None


def test_unmapped_va_or_unverified_root_gives_no_page_table_placement(dump, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    arch = X86_64Arch()
    monkeypatch.setattr(probes, "_walk_va", lambda d, a, r, va: None)
    assert probes._placed_by_page_tables(dump, arch, _root(), INIT_VA) is None
    assert probes._placed_by_page_tables(dump, arch, None, INIT_VA) is None
    monkeypatch.setattr(probes, "_root_without_init_task", lambda *a, **k: None)
    _only_deltas(monkeypatch)
    _blind_rank_finds_true_base(monkeypatch)
    result = probes.find_init_task(dump, "x86_64", runtime_symbols=SYMBOLS)
    assert result is not None and probes.CHECK_PAGE_TABLE_MAPS not in result.checks
