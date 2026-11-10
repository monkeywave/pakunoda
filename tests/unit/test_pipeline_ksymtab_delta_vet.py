"""N5-18: the ``__ksymtab`` carve's image delta is read back before it names.

The no-BTF branch now merges the vmcoreinfo note before the carve, so a PREL32
table names in one pass under the note's delta. A wrong delta would name every
export uniformly wrong, so `_vetted_carve_image_delta` reads it back at
``init_task`` and at the release ``init_uts_ns`` / ``linux_proc_banner`` hold
(`core.translate.image_delta_agreements`) and withholds one nothing agrees with.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from unittest.mock import patch

from pakunoda.arch.registry import X86_32, X86_64
from pakunoda.config import PakunodaConfig
from pakunoda.core.translate import AGREEMENT_INIT_TASK_WINDOW
from pakunoda.pipeline import PipelineResult
from pakunoda.pipeline_stages import table_carves
from pakunoda.pipeline_stages.kernel_tables import (
    _adopt_ksymtab_symbols,
    _delta_vet_symbols,
    _vetted_carve_image_delta,
)
from pakunoda.pipeline_stages.keys import (
    KSYMTAB_ADOPTED_KEY,
    KSYMTAB_DELTA_SOURCE_FIXED,
    KSYMTAB_DELTA_SOURCE_NOTE,
    KSYMTAB_DELTA_VET_KEY,
    KSYMTAB_DELTA_WITHHELD_WARNING,
)
from tests.unit.test_pipeline_ksymtab_carve_delta import _located, _note, _result

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.core.memory_dump import MemoryDump
    from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
    from tests.conftest import RawFactory

_RELEASE = "6.8.12"
_DUMP_SIZE = 0x20_0000
#: x86_64: the note's ``phys_base``; its delta is ``__START_KERNEL_map - phys_base``.
_PHYS_BASE = 0x10_0000
_START_KERNEL_MAP = 0xFFFF_FFFF_8000_0000
_NOTE_DELTA = _START_KERNEL_MAP - _PHYS_BASE
_SLIDE = 0x1_0000
#: Link-frame VAs; under the note delta and `_SLIDE` they land at
#: ``offset + _SLIDE + _PHYS_BASE`` physical.
_INIT_TASK = _START_KERNEL_MAP + 0x1000
_INIT_UTS_NS = _START_KERNEL_MAP + 0x2_0000
_PROC_BANNER = _START_KERNEL_MAP + 0x3_0000
_X86_64_SYMBOLS = {"init_task": _INIT_TASK, "linux_proc_banner": _PROC_BANNER}
#: i386: ``PAGE_OFFSET`` is the delta at every load base.
_PAGE_OFFSET = 0xC000_0000
_I386_INIT_TASK = _PAGE_OFFSET + 0x10_1000


def _phys(link_va: int, delta: int, slide: int) -> int:
    return link_va + slide - delta


def _swapper_at(phys: int) -> dict[int, bytes]:
    return {phys + 0x100: b"swapper/0\x00"}


def _x86_64_note() -> VMCoreinfoFacts:
    """The note this file vets under: slid by `_SLIDE`, ``phys_base`` `_PHYS_BASE`."""
    return _note(kernel_offset=_SLIDE, phys_base=_PHYS_BASE)


def _vet_x86_64(
    dump: MemoryDump, symbols: Mapping[str, int], *, note: VMCoreinfoFacts | None = None
) -> tuple[int | None, PipelineResult]:
    result = _result(note=note or _x86_64_note())
    return _vetted_carve_image_delta(result, dump, X86_64, symbols, _SLIDE), result


class TestAgreed:
    def test_init_task_window_agrees(self, raw_dump: RawFactory) -> None:
        dump = raw_dump(_DUMP_SIZE, _swapper_at(_phys(_INIT_TASK, _NOTE_DELTA, _SLIDE)))
        delta, result = _vet_x86_64(dump, _X86_64_SYMBOLS)

        assert delta == _NOTE_DELTA
        assert result.metadata[KSYMTAB_DELTA_VET_KEY] == {
            "delta": _NOTE_DELTA,
            "source": KSYMTAB_DELTA_SOURCE_NOTE,
            "checked": ["init_task", "linux_proc_banner"],
            "agreements": [AGREEMENT_INIT_TASK_WINDOW],
            "outcome": "agreed",
        }
        assert result.warnings == []

    def test_init_uts_ns_merged_into_symbols_alone_agrees_on_a_nameless_table(
        self, raw_dump: RawFactory
    ) -> None:
        """S2 ``CONFIG_KALLSYMS=n``: the note merge planted ``init_uts_ns`` in symbols."""
        uts_phys = _phys(_INIT_UTS_NS, _NOTE_DELTA, _SLIDE)
        dump = raw_dump(_DUMP_SIZE, {uts_phys + 0x40: _RELEASE.encode()})
        delta, result = _vet_x86_64(dump, {"init_uts_ns": _INIT_UTS_NS})

        assert delta == _NOTE_DELTA
        record = result.metadata[KSYMTAB_DELTA_VET_KEY]
        assert record["checked"] == ["init_uts_ns"]
        assert record["agreements"] == ["init_uts_ns:release"]
        assert record["outcome"] == "agreed"

    def test_the_fixed_i386_delta_is_vetted_too(self, raw_dump: RawFactory) -> None:
        dump = raw_dump(_DUMP_SIZE, _swapper_at(_phys(_I386_INIT_TASK, _PAGE_OFFSET, 0)))
        result = _result()
        delta = _vetted_carve_image_delta(result, dump, X86_32, {"init_task": _I386_INIT_TASK}, 0)

        assert delta == _PAGE_OFFSET
        assert result.metadata[KSYMTAB_DELTA_VET_KEY]["source"] == KSYMTAB_DELTA_SOURCE_FIXED


class TestFrame:
    def test_the_link_frame_names_are_reshifted_by_the_slide(self) -> None:
        checked = _delta_vet_symbols(X86_64, {"init_task": _INIT_TASK}, _SLIDE, release=_RELEASE)
        assert checked == {"init_task": _INIT_TASK + _SLIDE}

    def test_bytes_at_the_unslid_position_do_not_agree(self, raw_dump: RawFactory) -> None:
        """Planted where a missing re-shift would look: the vet must not find it."""
        dump = raw_dump(_DUMP_SIZE, _swapper_at(_phys(_INIT_TASK, _NOTE_DELTA, 0)))
        delta, result = _vet_x86_64(dump, {"init_task": _INIT_TASK})

        assert delta is None
        assert result.metadata[KSYMTAB_DELTA_VET_KEY]["outcome"] == "withheld"

    def test_the_vet_names_are_exactly_the_oracle_names(self) -> None:
        """Drift guard: a name `image_delta_agreements` reads must be one the vet offers."""
        symbols = {
            "init_task": _INIT_TASK,
            "init_uts_ns": _INIT_UTS_NS,
            "linux_proc_banner": _PROC_BANNER,
            "init_mm": _START_KERNEL_MAP + 0x4_0000,
        }
        checked = _delta_vet_symbols(X86_64, symbols, 0, release=_RELEASE)
        assert set(checked) == {"init_task", "init_uts_ns", "linux_proc_banner"}

    def test_release_names_are_not_checkable_without_a_release(self) -> None:
        checked = _delta_vet_symbols(X86_64, _X86_64_SYMBOLS, 0, release="")
        assert checked == {"init_task": _INIT_TASK}


class TestWithheld:
    def test_nothing_reading_back_withholds_and_warns(self, raw_dump: RawFactory) -> None:
        delta, result = _vet_x86_64(raw_dump(_DUMP_SIZE, {}), _X86_64_SYMBOLS)

        assert delta is None
        record = result.metadata[KSYMTAB_DELTA_VET_KEY]
        assert record["outcome"] == "withheld"
        assert record["agreements"] == []
        assert record["checked"] == ["init_task", "linux_proc_banner"]
        warning = KSYMTAB_DELTA_WITHHELD_WARNING.format(_NOTE_DELTA, "init_task, linux_proc_banner")
        assert result.warnings == [warning]


class TestUncheckedAndAbsent:
    def test_no_names_uses_the_delta_unvetted(self, raw_dump: RawFactory) -> None:
        delta, result = _vet_x86_64(raw_dump(_DUMP_SIZE, {}), {})

        assert delta == _NOTE_DELTA
        assert result.metadata[KSYMTAB_DELTA_VET_KEY]["outcome"] == "unchecked"
        assert result.metadata[KSYMTAB_DELTA_VET_KEY]["checked"] == []
        assert result.warnings == []

    def test_no_delta_records_nothing(self, raw_dump: RawFactory) -> None:
        result = _result()
        dump = raw_dump(_DUMP_SIZE, {})

        assert _vetted_carve_image_delta(result, dump, X86_64, _X86_64_SYMBOLS, 0) is None
        assert KSYMTAB_DELTA_VET_KEY not in result.metadata


class TestCarveWiring:
    def test_the_carve_receives_the_vetted_delta(self, raw_dump: RawFactory) -> None:
        captured: dict[str, Any] = {}

        def fake_carve(*_a: Any, **kwargs: Any) -> tuple[None, str]:
            captured.update(kwargs)
            return None, "stub"

        result = _result(note=_x86_64_note())
        with patch.object(table_carves, "carve_ksymtab", side_effect=fake_carve):
            table_carves._carve_ksymtab_facts(
                result,
                raw_dump(_DUMP_SIZE, {}),
                X86_64,
                PakunodaConfig(),
                _X86_64_SYMBOLS,
                _SLIDE,
                None,
            )

        assert captured["va_pa_delta"] is None
        assert result.metadata[KSYMTAB_DELTA_VET_KEY]["outcome"] == "withheld"


class TestAdoptedRecord:
    def test_named_count_counts_every_named_export(self) -> None:
        result = PipelineResult()
        facts = _located(symbols={"init_task": 1, "printk": 2})
        _adopt_ksymtab_symbols(result, {"printk": 9}, None, facts, {"init_task": 1, "printk": 2})

        record = result.metadata[KSYMTAB_ADOPTED_KEY]
        assert record["named_count"] == 2
        assert record["symbols"] == ["init_task"]
