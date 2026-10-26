"""Simulated kallsyms build regimes (`PakunodaConfig.kallsyms_regime`).

Evaluation-only: ``full`` must leave every result exactly as it was, and only
a harness that sets ``text_only`` or ``none`` may see anything differ. The
pure filter is pinned against the ``scripts/kallsyms.c`` rule, then each place
the scanners apply it.
"""

from __future__ import annotations

from contextlib import nullcontext
from dataclasses import replace
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.memory_dump import MemoryDump
from pakunoda.profile_selector import extract_and_deshift_kallsyms
from pakunoda.scanners.kallsyms_directed import (
    PATH_VMCOREINFO_DIRECTED,
    TABLE_PROVENANCE_KEY,
)
from pakunoda.scanners.kallsyms_regime import (
    KALLSYMS_REGIME_KEY,
    TextOnlyView,
    is_kallsyms_note_symbol,
    strip_regime_vmcoreinfo_symbols,
    text_only_view,
)
from pakunoda.scanners.kallsyms_scanner import (
    DecodedTable,
    KallsymsScanner,
    _emit_decoded_symbols,
    _emit_under_regime,
)
from pakunoda.scanners.vmcoreinfo_scanner import VMCoreinfoScanner
from tests.fixtures import generate_fixtures
from tests.fixtures.generate_fixtures import (
    KallsymsContainer,
    synthetic_kallsyms_container,
    write_kallsyms_container_dump,
)
from tests.unit.scanners.test_kallsyms_vmcoreinfo_directed import (
    TOKEN_TABLE_PHYS,
    _decoded,
    _note,
    _token_dump,
)

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from pakunoda.scanners.kallsyms_regime import KallsymsRegime

STEXT = 0xFFFFFFFF81000000
ETEXT = 0xFFFFFFFF82000000
SINITTEXT = 0xFFFFFFFF83000000
EINITTEXT = 0xFFFFFFFF83100000
DATA = 0xFFFFFFFF84000000

#: Marker instances every table below opens with.
MARKERS: list[tuple[tuple[str, str], int]] = [
    (("T", "_stext"), STEXT),
    (("T", "_etext"), ETEXT),
    (("T", "_sinittext"), SINITTEXT),
    (("T", "_einittext"), EINITTEXT),
]


def _split(
    rows: list[tuple[tuple[str, str], int]],
) -> tuple[list[tuple[str, str]], list[int]]:
    return [row[0] for row in rows], [row[1] for row in rows]


def _view_names(view: TextOnlyView) -> list[str]:
    return [name for _, name in view.decoded]


def _names(rows: list[tuple[tuple[str, str], int]]) -> list[str]:
    return _view_names(text_only_view(*_split(rows)))


class TestConfigDefault:
    def test_the_default_regime_is_full(self) -> None:
        assert PakunodaConfig().kallsyms_regime == "full"

    def test_default_configs_still_compare_equal(self) -> None:
        assert PakunodaConfig() == PakunodaConfig()
        assert PakunodaConfig() == PakunodaConfig(kallsyms_regime="full")
        assert PakunodaConfig() != PakunodaConfig(kallsyms_regime="text_only")


class TestTextOnlyRanges:
    def test_both_range_boundaries_are_inclusive(self) -> None:
        rows = MARKERS + [
            (("t", "at_stext"), STEXT),
            (("t", "below_etext"), ETEXT - 1),
            (("t", "at_sinittext"), SINITTEXT),
            (("t", "below_einittext"), EINITTEXT - 1),
        ]
        assert set(_names(rows)) == {name for (_, name), _ in rows}

    def test_outside_both_ranges_drops_whatever_the_letter(self) -> None:
        rows = MARKERS + [
            (("T", "before_stext"), STEXT - 1),
            (("t", "between_ranges"), ETEXT + 1),
            (("T", "after_einittext"), EINITTEXT + 1),
            (("D", "init_task"), DATA),
        ]
        assert _names(rows) == ["_stext", "_etext", "_sinittext", "_einittext"]

    def test_a_data_letter_inside_text_is_kept(self) -> None:
        """Selection is by address, never by type letter."""
        assert "odd" in _names(MARKERS + [(("d", "odd"), STEXT + 8)])

    def test_another_name_at_etext_is_dropped_but_etext_kept(self) -> None:
        rows = MARKERS + [(("t", "at_etext"), ETEXT), (("t", "at_einit"), EINITTEXT)]
        kept = _names(rows)
        assert "_etext" in kept and "_einittext" in kept
        assert "at_etext" not in kept and "at_einit" not in kept

    def test_per_cpu_offsets_drop(self) -> None:
        rows = MARKERS + [
            (("D", "fixed_percpu_data"), 0x0),
            (("D", "cpu_number"), 0x1DFC0),
            (("A", "negative_percpu"), 0xFFFFFFFFFFFFF000),
        ]
        assert _names(rows) == ["_stext", "_etext", "_sinittext", "_einittext"]

    def test_markers_come_from_the_first_instance(self) -> None:
        rows = MARKERS + [(("t", "_etext"), DATA), (("t", "late"), DATA - 1)]
        assert "late" not in _names(rows)

    def test_a_zero_address_marker_yields_to_the_next_instance(self) -> None:
        """The first *non-zero* instance of a marker defines the range."""
        rows = [(("T", "_stext"), 0)] + MARKERS + [(("t", "low"), 0x1000)]
        view = text_only_view(*_split(rows))
        assert view.fallback_used is False
        assert "low" not in _view_names(view)
        assert dict(zip(_view_names(view), view.addresses, strict=True))["_stext"] == STEXT

    def test_entries_beyond_the_address_array_drop(self) -> None:
        decoded, addresses = _split(MARKERS + [(("t", "tail"), STEXT + 1)])
        view = text_only_view(decoded, addresses[:-1])
        assert len(view.decoded) == len(view.addresses) == 4


class TestTextOnlyFallback:
    def test_full_markers_use_no_fallback(self) -> None:
        decoded, addresses = _split(MARKERS)
        assert text_only_view(decoded, addresses).fallback_used is False

    def test_missing_sinittext_falls_back_to_letters(self) -> None:
        rows = [MARKERS[0], MARKERS[1]] + [
            (("t", "init_text"), SINITTEXT + 4),
            (("W", "weak_init"), SINITTEXT + 8),
            (("d", "init_data"), SINITTEXT + 12),
        ]
        decoded, addresses = _split(rows)
        view = text_only_view(decoded, addresses)
        assert view.fallback_used is True
        assert _view_names(view) == ["_stext", "_etext", "init_text", "weak_init"]

    def test_init_range_alone_selects_by_address_then_by_letter(self) -> None:
        rows = [MARKERS[2], MARKERS[3]] + [
            (("d", "in_init"), SINITTEXT + 4),
            (("t", "text_letter"), STEXT + 4),
            (("D", "data_letter"), DATA),
            (("t", "at_einit"), EINITTEXT),
        ]
        view = text_only_view(*_split(rows))
        assert view.fallback_used is True
        assert _view_names(view) == [
            "_sinittext",
            "_einittext",
            "in_init",
            "text_letter",
        ]

    def test_missing_stext_keeps_only_text_letters(self) -> None:
        rows = [(("t", "a"), STEXT), (("D", "b"), STEXT + 1), (("w", "c"), DATA)]
        decoded, addresses = _split(rows)
        view = text_only_view(decoded, addresses)
        assert view.fallback_used is True
        assert _view_names(view) == ["a", "c"]


class TestTextOnlyPurity:
    def test_inputs_are_not_mutated(self) -> None:
        decoded, addresses = _split(MARKERS + [(("D", "init_task"), DATA)])
        before = (list(decoded), list(addresses))
        view = text_only_view(decoded, addresses)
        assert (decoded, addresses) == before
        assert isinstance(view.decoded, tuple) and isinstance(view.addresses, tuple)


class TestEmitUnderRegime:
    def _rows(self) -> list[tuple[tuple[str, str], int]]:
        # The data instance is global and higher, so `_replaces_duplicate`
        # would emit it over the file-static text instance under `full`.
        return MARKERS + [
            (("t", "dup"), STEXT + 0x10),
            (("D", "dup"), DATA),
            (("D", "init_task"), DATA + 8),
        ]

    def test_full_equals_the_unfiltered_emit(self) -> None:
        decoded, addresses = _split(self._rows())
        symbols, types, fallback = _emit_under_regime(decoded, addresses, "full")
        assert (symbols, types) == _emit_decoded_symbols(decoded, addresses)
        assert symbols["dup"] == DATA and fallback is None

    def test_text_only_emits_the_text_instance_of_a_duplicate(self) -> None:
        decoded, addresses = _split(self._rows())
        symbols, types, fallback = _emit_under_regime(decoded, addresses, "text_only")
        assert symbols["dup"] == STEXT + 0x10 and types["dup"] == "t"
        assert "init_task" not in symbols
        assert fallback is False


def _decode_container(
    tmp_path: Path,
    regime: KallsymsRegime,
    *,
    backward: bool,
    container: KallsymsContainer | None = None,
) -> DecodedTable | None:
    """Decode a synthetic 6.4-shaped table on the fast or the backward path.

    The backward sweep is reached by giving the fast path no ``num_syms``
    candidate to try. *container* defaults to the plain 13,000-symbol one.
    """
    tmp_path.mkdir(parents=True, exist_ok=True)
    if container is None:
        container = synthetic_kallsyms_container(num_syms=13_000)
    path = write_kallsyms_container_dump(tmp_path, container)
    no_fast_path = patch.object(KallsymsScanner, "_compute_num_syms_candidates", return_value=[])
    with MemoryDump(path) as dump, no_fast_path if backward else nullcontext():
        return KallsymsScanner(kernel_version="6.8.0")._try_decode_symbols(
            dump,
            container.token_table_phys,
            container.tokens,
            X86_64Arch(),
            PakunodaConfig(kallsyms_regime=regime),
            token_index_phys=container.token_index_phys,
        )


#: Placeholder renames that give the synthetic container both text ranges and
#: a duplicate name, keyed by the placeholder's rank in address order. Every
#: placeholder is ``tsym_NNNNNN`` (11 bytes); `_PAD_RANK` absorbs the 4 bytes
#: ``T_etext`` is short by, because `synthetic_kallsyms_container` asserts the
#: names blob keeps the length its layout was computed from.
_RANGED_RENAMES = {
    100: "tdup_symbol",
    6_000: "T_etext",
    7_000: "tsym_between",
    8_000: "T_sinittext",
    8_500: "tsym_in_init",
    9_000: "T_einittext",
    10_000: "Ddup_symbol",
}
_PAD_RANK = 200


def _with_ranged_renames(
    original: Callable[..., list[tuple[int, str]]],
    placed: dict[str, int],
) -> Callable[..., list[tuple[int, str]]]:
    """Wrap `_synthetic_symbol_entries`, recording each renamed entry's address.

    *placed* is keyed by the lettered text (``tdup_symbol``, ``Ddup_symbol``),
    so both instances of the duplicate keep their address.

    ``tsym_between`` is renamed to a name one byte longer only to make it
    findable; `_PAD_RANK` absorbs that byte too.
    """

    def entries(*args: Any, **kwargs: Any) -> list[tuple[int, str]]:
        rows = original(*args, **kwargs)
        ranks = [i for i, (_, text) in enumerate(rows) if text.startswith("tsym_")]
        renames = dict(_RANGED_RENAMES)
        deficit = sum(11 - len(text) for text in renames.values())
        renames[_PAD_RANK] = rows[ranks[_PAD_RANK]][1] + "x" * deficit
        for rank, text in renames.items():
            address = rows[ranks[rank]][0]
            rows[ranks[rank]] = (address, text)
            placed[text] = address
        return rows

    return entries


def _ranged_container() -> tuple[KallsymsContainer, dict[str, int]]:
    """A container holding ``_stext``..``_etext``, the init pair and a dup."""
    placed: dict[str, int] = {}
    wrapper = _with_ranged_renames(generate_fixtures._synthetic_symbol_entries, placed)
    with patch.object(generate_fixtures, "_synthetic_symbol_entries", wrapper):
        container = synthetic_kallsyms_container(num_syms=13_000)
    return container, placed


class TestDecodePaths:
    """Both `_emit_decoded_symbols` call sites see the regime."""

    @pytest.mark.parametrize("backward", [False, True])
    def test_full_carries_no_record(self, tmp_path: Path, backward: bool) -> None:
        decoded = _decode_container(tmp_path, "full", backward=backward)
        assert decoded is not None and decoded.text_range_fallback is None

    @pytest.mark.parametrize("backward", [False, True])
    def test_text_only_cuts_the_table_and_records_it(self, tmp_path: Path, backward: bool) -> None:
        full = _decode_container(tmp_path / "full", "full", backward=backward)
        text = _decode_container(tmp_path / "text", "text_only", backward=backward)
        assert full is not None and text is not None
        assert set(text.symbols) < set(full.symbols)
        # The fixture has no `_etext`, so the letter fallback stands in.
        assert text.text_range_fallback is True
        assert text.anchors.decoded_entries == full.anchors.decoded_entries


class TestDecodeByAddressRange:
    """The real decode runs the range rule when the table holds its markers."""

    @pytest.mark.parametrize("backward", [False, True])
    def test_text_only_keeps_text_and_init_by_address(self, tmp_path: Path, backward: bool) -> None:
        container, placed = _ranged_container()
        full = _decode_container(tmp_path / "full", "full", backward=backward, container=container)
        text = _decode_container(
            tmp_path / "text", "text_only", backward=backward, container=container
        )
        assert full is not None and text is not None
        assert text.text_range_fallback is False
        # `full` emits the higher, global data instance; `text_only` never
        # saw it, so the text instance is what remains.
        assert full.symbols["dup_symbol"] == placed["Ddup_symbol"]
        assert text.symbols["dup_symbol"] == placed["tdup_symbol"]
        assert text.symbol_types["dup_symbol"] == "t"
        assert text.symbols["sym_in_init"] == placed["tsym_in_init"]
        assert "sym_between" in full.symbols
        assert "sym_between" not in text.symbols


class TestDecodeMemo:
    """The regime is part of the decode memo's key.

    Runs on the backward sweep: a fast-path success returns its `DecodedTable`
    without calling `_memoise`, so only the backward path's results (and every
    refusal) are memoised today.
    """

    def test_regimes_memoise_apart_and_a_repeat_hits(self, tmp_path: Path) -> None:
        container = synthetic_kallsyms_container(num_syms=13_000)
        path = write_kallsyms_container_dump(tmp_path, container)
        scanner = KallsymsScanner(kernel_version="6.8.0")

        def decode(regime: KallsymsRegime) -> DecodedTable | None:
            return scanner._try_decode_symbols(
                dump,
                container.token_table_phys,
                container.tokens,
                X86_64Arch(),
                PakunodaConfig(kallsyms_regime=regime),
                token_index_phys=container.token_index_phys,
            )

        no_fast_path = patch.object(
            KallsymsScanner, "_compute_num_syms_candidates", return_value=[]
        )
        with MemoryDump(path) as dump, no_fast_path:
            full, text = decode("full"), decode("text_only")
            assert full is not None and text is not None
            assert full is not text and full.symbols != text.symbols
            assert decode("full") is full and decode("text_only") is text


class TestExtractUnderNone:
    def test_none_yields_no_kallsyms_where_full_does(self, tmp_path: Path) -> None:
        container = synthetic_kallsyms_container(num_syms=13_000)
        path = write_kallsyms_container_dump(tmp_path, container)

        def extract(regime: KallsymsRegime) -> dict[str, int]:
            with MemoryDump(path) as dump:
                symbols: dict[str, int] = extract_and_deshift_kallsyms(
                    dump,
                    X86_64Arch(),
                    PakunodaConfig(kallsyms_regime=regime),
                    banner_hints=[],
                    kernel_version="6.8.0",
                ).symbols
            return symbols

        assert extract("full")
        assert extract("none") == {}


class TestDirectedPathRecordsTheRegime:
    """The note-directed table is built by `_build_kallsyms_result` too.

    The decode is stubbed, as in ``test_kallsyms_vmcoreinfo_directed``: the
    seam under test is that the directed path hands the run's regime to the
    decode and carries the decode's record into the result.
    """

    def test_text_only_directed_result_carries_the_record(self) -> None:
        seen: list[PakunodaConfig] = []

        def fake_decode(*args: Any, **_kwargs: Any) -> DecodedTable:
            seen.append(args[4])
            return replace(_decoded(), text_range_fallback=False)

        scanner = KallsymsScanner(vmcoreinfo_note=_note())
        config = PakunodaConfig(kallsyms_regime="text_only")
        with (
            patch.object(scanner, "_try_decode_symbols", fake_decode),
            patch.object(scanner, "_scan_by_search") as search,
        ):
            results = scanner._scan(_token_dump(), X86_64Arch(), config)  # type: ignore[arg-type]
        search.assert_not_called()
        assert results[0].offset == TOKEN_TABLE_PHYS
        assert results[0].metadata[TABLE_PROVENANCE_KEY]["path"] == (PATH_VMCOREINFO_DIRECTED)
        assert results[0].metadata[KALLSYMS_REGIME_KEY] == {
            "regime": "text_only",
            "text_range_fallback": False,
        }
        assert seen and all(c.kallsyms_regime == "text_only" for c in seen)


class TestResultMetadata:
    def _table(self, fallback: bool | None) -> DecodedTable:
        return DecodedTable({"_stext": STEXT}, {"_stext": "T"}, None, text_range_fallback=fallback)

    def test_full_adds_no_regime_key(self) -> None:
        result = KallsymsScanner()._build_kallsyms_result(0, self._table(None), [])
        assert KALLSYMS_REGIME_KEY not in result.metadata

    def test_a_simulated_regime_is_recorded(self) -> None:
        table = self._table(True)
        result = KallsymsScanner()._build_kallsyms_result(0, table, [])
        assert result.metadata[KALLSYMS_REGIME_KEY] == {
            "regime": "text_only",
            "text_range_fallback": True,
        }


class TestNoneRegimeScan:
    def test_scan_returns_nothing_and_never_directs(self) -> None:
        scanner = KallsymsScanner()
        with (
            patch.object(scanner, "_directed_or_refusal") as directed,
            patch.object(scanner, "_scan_by_search") as search,
        ):
            results = scanner._scan(
                None,
                X86_64Arch(),
                PakunodaConfig(kallsyms_regime="none"),  # type: ignore[arg-type]
            )
        assert results == []
        directed.assert_not_called()
        search.assert_not_called()

    def test_full_still_runs_both_paths(self) -> None:
        scanner = KallsymsScanner()
        with (
            patch.object(scanner, "_directed_or_refusal", return_value="x") as d,
            patch.object(scanner, "_scan_by_search", return_value=[]) as s,
        ):
            scanner._scan(None, X86_64Arch(), PakunodaConfig())  # type: ignore[arg-type]
        d.assert_called_once()
        s.assert_called_once()


#: The ``SYMBOL()`` names ``kernel/crash_core.c`` guards with
#: ``#ifdef CONFIG_KALLSYMS`` (v6.1, v6.8).
KALLSYMS_NOTE_SYMBOLS = frozenset(
    {
        "kallsyms_names",
        "kallsyms_num_syms",
        "kallsyms_token_table",
        "kallsyms_token_index",
        "kallsyms_offsets",
        "kallsyms_relative_base",
        "kallsyms_addresses",
    }
)

_NOTE_SYMBOLS = {
    name: 0xFFFFFFFF81000000 + i
    for i, name in enumerate(
        sorted(KALLSYMS_NOTE_SYMBOLS | {"_stext", "init_uts_ns", "swapper_pg_dir"})
    )
}


def _scan_note(tmp_path: Path, regime: KallsymsRegime) -> dict[str, int]:
    lines = ["OSRELEASE=6.8.0-52-generic"] + [
        f"SYMBOL({name})={value:x}" for name, value in _NOTE_SYMBOLS.items()
    ]
    path = tmp_path / "note.raw"
    path.write_bytes(b"\x00" * 64 + "\n".join(lines).encode() + b"\n" + b"\x00" * 64)
    with MemoryDump(path) as dump:
        results = VMCoreinfoScanner().scan(dump, None, PakunodaConfig(kallsyms_regime=regime))
    symbols: dict[str, int] = results[0].metadata["symbols"]
    return symbols


class TestVmcoreinfoStrip:
    def test_none_strips_exactly_the_seven_names(self, tmp_path: Path) -> None:
        kept = _scan_note(tmp_path, "none")
        assert set(kept) == {"_stext", "init_uts_ns", "swapper_pg_dir"}
        assert kept["_stext"] == _NOTE_SYMBOLS["_stext"]

    @pytest.mark.parametrize("regime", ["full", "text_only"])
    def test_other_regimes_leave_the_note_alone(
        self, tmp_path: Path, regime: KallsymsRegime
    ) -> None:
        assert _scan_note(tmp_path, regime) == _NOTE_SYMBOLS

    def test_strip_returns_a_new_dict(self) -> None:
        source = dict(_NOTE_SYMBOLS)
        stripped = strip_regime_vmcoreinfo_symbols(source)
        assert source == _NOTE_SYMBOLS and stripped is not source

    def test_the_predicate_matches_exactly_the_guarded_names(self) -> None:
        matched = {name for name in _NOTE_SYMBOLS if is_kallsyms_note_symbol(name)}
        assert matched == KALLSYMS_NOTE_SYMBOLS


def test_text_ranges_is_public_and_the_private_name_is_an_alias() -> None:
    from pakunoda.scanners import kallsyms_regime

    assert kallsyms_regime.TEXT_RANGES == (("_stext", "_etext"), ("_sinittext", "_einittext"))
    assert kallsyms_regime._TEXT_RANGES is kallsyms_regime.TEXT_RANGES
