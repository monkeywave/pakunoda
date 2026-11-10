"""N5-12 part (i): giving the ``__ksymtab`` carve an image delta on text-only images.

On a ``CONFIG_KALLSYMS_ALL=n`` image the export table is the one other source
of ``init_task``. Measured on 2026-10-18: Debian 10 i686 4.19, S2 6.8 x86_64 and
Debian 12 arm64 6.1 all located their table and named nothing while the carve
ran before the vmcoreinfo note merged. Pinned here at the wiring: a port whose
delta is fixed at build time (i386, ``PAGE_OFFSET``) hands it to the carve at its
own rung (`_carve_image_delta`, `_image_delta_candidates`); a port whose delta is
a boot fact gets the note's delta because the note now merges before the rung.
The layout leg's decline then says what the carve did (`_ksymtab_carve_state`).
"""

from __future__ import annotations

import ast
import inspect
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

from pakunoda.arch.registry import AARCH64, X86_32, X86_64
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.pipeline import PipelineResult
from pakunoda.pipeline_stages import no_btf as no_btf_stage
from pakunoda.pipeline_stages.kaslr import CarveDelta, _carve_image_delta, _image_delta_candidates
from pakunoda.pipeline_stages.kernel_tables import _ksymtab_carve_inputs
from pakunoda.pipeline_stages.keys import (
    KSYMTAB_ADOPTED_KEY,
    KSYMTAB_DELTA_SOURCE_FIXED,
    KSYMTAB_DELTA_SOURCE_NOTE,
    LAYOUT_TYPES_KEY,
)
from pakunoda.pipeline_stages.layout_leg import (
    _adopt_layout_derivations,
    _InitTaskPlacement,
    _ksymtab_carve_state,
    _record_layout_run,
    _synthesise_layout_banner,
)
from pakunoda.recovery.ksymtab import LAYOUT_PREL32_V3, KsymtabFacts
from pakunoda.recovery.layout.derived import Derivation
from pakunoda.recovery.layout.reads import DATA_SIDE_ROOT_LABEL
from tests.conftest import banner_result
from tests.unit.test_pipeline_ksymtab import _facts

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pakunoda.core.scan_result import ScanResult

_PAGE_OFFSET = 0xC000_0000
#: The CentOS capture's measured note: ``phys_base`` 0x13c400000, so x86_64's
#: delta is ``0xffffffff80000000 - 0x13c400000``.
_PHYS_BASE = 5305794560
_NOTE_DELTA = 0xFFFF_FFFE_43C0_0000


def _note(
    *,
    kernel_offset: int = 0,
    phys_base: int = _PHYS_BASE,
    symbols: Mapping[str, int] | None = None,
) -> VMCoreinfoFacts:
    """A merged note publishing *phys_base* and the given ``KERNELOFFSET``."""
    return VMCoreinfoFacts(
        osrelease="6.8.12",
        kernel_offset=kernel_offset,
        symbols=dict(symbols or {}),
        numbers={"phys_base": phys_base},
        page_size=4096,
        cross_validated=True,
        compared_symbols=0,
    )


def _located(
    *,
    symbols: Mapping[str, int] | None = None,
    va_pa_delta: int | None = None,
    entry_count: int = 2124,
) -> KsymtabFacts:
    """A PREL32 carve's facts; located-only by default (no names, no delta)."""
    return _facts(
        symbols=dict(symbols or {}),
        entry_count=entry_count,
        layout=LAYOUT_PREL32_V3,
        va_pa_delta=va_pa_delta,
    )


def _result(
    *,
    note: VMCoreinfoFacts | None = None,
    facts: KsymtabFacts | None = None,
    release: str = "6.8.12",
) -> PipelineResult:
    result = PipelineResult(kernel_version=release)
    result.vmcoreinfo = note
    result.ksymtab = facts
    return result


class TestFixedImageDeltaReachesTheCarve:
    """Which delta the carve receives: the note's, else the port's build-time one."""

    def test_the_note_delta_wins_when_it_is_usable(self) -> None:
        result = _result(note=_note())
        assert _carve_image_delta(result, X86_64, 0) == CarveDelta(
            _NOTE_DELTA, KSYMTAB_DELTA_SOURCE_NOTE
        )

    def test_the_build_time_delta_stands_in_without_a_note(self) -> None:
        assert _carve_image_delta(_result(), X86_32, 0) == CarveDelta(
            _PAGE_OFFSET, KSYMTAB_DELTA_SOURCE_FIXED
        )

    def test_a_boot_time_port_without_a_note_has_no_delta(self) -> None:
        assert _carve_image_delta(_result(), X86_64, 0) is None
        assert _carve_image_delta(_result(), AARCH64, 0) is None

    def test_a_withheld_note_delta_falls_back_to_the_fixed_delta_only_where_one_exists(
        self,
    ) -> None:
        """A slid note with no slide established is withheld; x86_64 then has nothing."""
        withheld = _result(note=_note(kernel_offset=0xC20_0000))
        assert _carve_image_delta(withheld, X86_64, 0) is None

    def test_the_carve_inputs_carry_the_fixed_delta(self) -> None:
        delta = _carve_image_delta(_result(), X86_32, 0x400_0000)
        assert delta is not None
        inputs = _ksymtab_carve_inputs(_result(), 0x400_0000, None, image_delta=delta.value)
        assert inputs["va_pa_delta"] == _PAGE_OFFSET


class TestImageDeltaCandidates:
    """The layout leg validates every delta, so the fixed one is one more to try."""

    def test_the_fixed_delta_is_a_candidate_after_the_note_and_before_the_banner(self) -> None:
        result = _result(facts=_located(va_pa_delta=0x1111))
        with patch("pakunoda.pipeline_stages.kaslr.settled_banner_phys", return_value=0x200):
            deltas = _image_delta_candidates(result, X86_32, {"linux_banner": 0xC000_0300}, 0)
        assert deltas == [0x1111, _PAGE_OFFSET, 0xC000_0100]

    def test_a_fixed_delta_equal_to_another_candidate_is_listed_once(self) -> None:
        result = _result(facts=_located(va_pa_delta=_PAGE_OFFSET))
        assert _image_delta_candidates(result, X86_32, {}, 0) == [_PAGE_OFFSET]

    def test_a_port_without_a_fixed_delta_adds_nothing(self) -> None:
        assert _image_delta_candidates(_result(), X86_64, {}, 0) == []


class TestKsymtabCarveStateInTheDecline:
    def test_nothing_is_said_when_the_carve_never_ran(self) -> None:
        assert _ksymtab_carve_state(_result()) == ""

    def test_a_located_unnamed_table_says_so(self) -> None:
        result = _result()
        result.metadata[KSYMTAB_ADOPTED_KEY] = {"symbols": [], "entry_count": 8392}
        assert _ksymtab_carve_state(result) == (
            "; the __ksymtab carve located 8,392 exports but named none (no image delta)"
        )

    def test_a_named_table_without_init_task_says_so(self) -> None:
        result = _result()
        result.metadata[KSYMTAB_ADOPTED_KEY] = {"symbols": ["a", "b"], "entry_count": 8392}
        assert _ksymtab_carve_state(result) == (
            "; the __ksymtab carve named 2 exports, none of them init_task"
        )


_BANNER = b"Linux version 4.19.0-12-686 (debian-kernel@lists.debian.org)\n\x00"
_I386_SHIFT = 0x400_0000
_BANNER_PHYS = 0x0590_0000


def _hit(phys: int, data: bytes = _BANNER) -> ScanResult:
    """A ``linux_banner`` scan hit at *phys* carrying *data*."""
    return banner_result(offset=phys, data=data)


def _banner_result(*, offset: int = _BANNER_PHYS, banner_phys: int | None = None) -> PipelineResult:
    """A run with one banner hit at *offset*; *banner_phys* is the copy the pipeline recorded."""
    result = PipelineResult(kernel_version="4.19.0-12-686")
    result.banner_bytes = _BANNER
    result.banner_phys = banner_phys
    result.scan_results = [_hit(offset)]
    return result


def _synthesise(
    result: PipelineResult, syms: dict[str, int], runtime: dict[str, int]
) -> dict[str, Any]:
    placed = _InitTaskPlacement(MagicMock(va_pa_delta=_PAGE_OFFSET), MagicMock(), 0x0560_0000, ())
    return _synthesise_layout_banner(result, X86_32, syms, runtime, _I386_SHIFT, placed)


class TestSynthesiseLayoutBanner:
    """``linux_banner`` gap-filled from the settled banner and the validated delta."""

    def test_a_banner_kallsyms_named_is_left_untouched(self) -> None:
        syms, runtime = {"linux_banner": 0xC180_0000}, {"linux_banner": 0xC580_0000}
        assert _synthesise(_banner_result(), syms, runtime) == {}
        assert syms == {"linux_banner": 0xC180_0000}
        assert runtime == {"linux_banner": 0xC580_0000}

    def test_no_copy_in_the_image_window_adds_nothing(self) -> None:
        """A banner far below the image (a dmesg copy) lands outside the window."""
        syms: dict[str, int] = {}
        runtime: dict[str, int] = {}
        assert _synthesise(_banner_result(offset=0x10), syms, runtime) == {}
        assert syms == {} and runtime == {}

    def test_the_image_copy_fills_both_frames_and_the_record(self) -> None:
        syms: dict[str, int] = {}
        runtime: dict[str, int] = {}
        fragment = _synthesise(_banner_result(), syms, runtime)
        assert runtime["linux_banner"] == _BANNER_PHYS + _PAGE_OFFSET
        assert syms["linux_banner"] == _BANNER_PHYS + _PAGE_OFFSET - _I386_SHIFT
        assert fragment == {
            "linux_banner": {
                "address": syms["linux_banner"],
                "evidence": "settled .rodata banner at phys 0x5900000 + validated image "
                "delta 0xc0000000",
            }
        }

    def test_the_settled_copy_wins_over_a_log_buffer_copy_nearer_init_task(self) -> None:
        """2.6.26: the ``__log_buf`` copy sits in the image window, closer to init_task."""
        result = _banner_result(banner_phys=_BANNER_PHYS)
        result.scan_results.append(_hit(0x0560_1000))
        syms: dict[str, int] = {}
        _synthesise(result, syms, {})
        assert syms["linux_banner"] == _BANNER_PHYS + _PAGE_OFFSET - _I386_SHIFT

    def test_no_settled_banner_adds_nothing(self) -> None:
        result = _banner_result()
        result.scan_results.append(_hit(0x0560_1000))
        result.banner_bytes = None
        syms: dict[str, int] = {}
        assert _synthesise(result, syms, {}) == {}
        assert syms == {}

    def test_an_unplaced_init_task_adds_nothing(self) -> None:
        syms: dict[str, int] = {}
        placed = _InitTaskPlacement(None, None, None, ("no delta",))
        assert (
            _synthesise_layout_banner(_banner_result(), X86_32, syms, {}, _I386_SHIFT, placed) == {}
        )
        assert syms == {}

    def test_the_settled_banner_is_not_looked_up_when_nothing_can_use_it(self) -> None:
        placed = _InitTaskPlacement(None, None, None, ("no delta",))
        with patch("pakunoda.pipeline_stages.layout_leg.settled_banner_phys") as settled:
            _synthesise_layout_banner(_banner_result(), X86_32, {}, {}, _I386_SHIFT, placed)
            _synthesise_layout_banner(
                _banner_result(),
                X86_32,
                {"linux_banner": 1},
                {},
                _I386_SHIFT,
                _InitTaskPlacement(MagicMock(va_pa_delta=_PAGE_OFFSET), MagicMock(), 1, ()),
            )
        settled.assert_not_called()


#: ``init_task``'s phys in `_synthesise`, and copies placed around it for the fallback.
_INIT_TASK_PHYS = 0x0560_0000
_OUTSIDE_WINDOW = 0x10
_RODATA_COPY = 0x0520_0000


def _unlanded_settled_result(*hits: ScanResult) -> PipelineResult:
    """A run whose settled copy lands outside the window, with *hits* scanned after it."""
    result = _banner_result(offset=_OUTSIDE_WINDOW, banner_phys=_OUTSIDE_WINDOW)
    result.scan_results.extend(hits)
    return result


class TestSynthesiseLayoutBannerFallback:
    """A settled copy outside the window falls back to the nearest same-text copy below it."""

    def test_the_same_text_copy_below_init_task_is_taken(self) -> None:
        result = _unlanded_settled_result(
            _hit(_INIT_TASK_PHYS + 0x1000),  # __log_buf-like: nearer, but above
            _hit(0x0550_0000, b"Linux version 4.19.0-12-686 #0 placeholder\n\x00"),
            _hit(_RODATA_COPY),
            _hit(0x0500_0000),  # same text, below, but farther
        )
        syms: dict[str, int] = {}
        fragment = _synthesise(result, syms, {})
        assert syms["linux_banner"] == _RODATA_COPY + _PAGE_OFFSET - _I386_SHIFT
        assert fragment["linux_banner"]["evidence"] == (
            "running image's .rodata banner at phys 0x5200000 + validated image delta "
            "0xc0000000 (settled copy at 0x10 lands outside the image window; 2 other "
            "same-text copies rejected)"
        )

    def test_no_same_text_copy_below_init_task_adds_nothing(self) -> None:
        result = _unlanded_settled_result(
            _hit(_INIT_TASK_PHYS + 0x1000),
            _hit(_RODATA_COPY, b"Linux version 4.19.0-12-686 #0 placeholder\n\x00"),
        )
        syms: dict[str, int] = {}
        assert _synthesise(result, syms, {}) == {}
        assert syms == {}

    def test_a_landed_settled_copy_wins_over_a_nearer_copy_below_init_task(self) -> None:
        result = _banner_result(banner_phys=_BANNER_PHYS)
        result.scan_results.append(_hit(_INIT_TASK_PHYS - 0x1000))
        syms: dict[str, int] = {}
        fragment = _synthesise(result, syms, {})
        assert syms["linux_banner"] == _BANNER_PHYS + _PAGE_OFFSET - _I386_SHIFT
        assert fragment["linux_banner"]["evidence"] == (
            "settled .rodata banner at phys 0x5900000 + validated image delta 0xc0000000"
        )


def _run(*derived: Derivation, pgd_va: int | None = None, root_source: str = "init_mm+0x24") -> Any:
    """A `LayoutLegRun` stand-in carrying only what the adoption reads."""
    report = MagicMock(derived_pgd_va=pgd_va, derived_from=root_source)
    return MagicMock(derived=derived, walker_report=report)


_RUNTIME_MM = 0xC5A0_0000


class TestAdoptLayoutDerivations:
    """The leg's derived instances become link-frame ISF symbols, gap-only."""

    def test_a_derived_variable_is_deshifted_and_recorded(self) -> None:
        syms: dict[str, int] = {}
        adopted = _adopt_layout_derivations(
            X86_32,
            syms,
            _I386_SHIFT,
            _run(Derivation("init_mm", _RUNTIME_MM, "mm line")),
        )
        assert syms == {"init_mm": _RUNTIME_MM - _I386_SHIFT}
        assert adopted == {"init_mm": {"address": _RUNTIME_MM - _I386_SHIFT, "evidence": "mm line"}}

    def test_a_name_kallsyms_answered_is_left_untouched(self) -> None:
        syms = {"init_mm": 0xC100_0000}
        run = _run(Derivation("init_mm", _RUNTIME_MM, "mm line"))
        assert _adopt_layout_derivations(X86_32, syms, _I386_SHIFT, run) == {}
        assert syms == {"init_mm": 0xC100_0000}

    def test_the_record_names_only_what_was_adopted(self) -> None:
        syms = {"init_mm": 0xC100_0000}
        run = _run(
            Derivation("init_mm", _RUNTIME_MM, "mm line"),
            Derivation("init_files", 0xC5A1_0000, "files line"),
        )
        adopted = _adopt_layout_derivations(X86_32, syms, _I386_SHIFT, run)
        assert list(adopted) == ["init_files"]
        assert syms["init_mm"] == 0xC100_0000

    def test_kthreadd_is_a_task_not_a_symbol(self) -> None:
        syms: dict[str, int] = {}
        run = _run(Derivation("kthreadd", 0xF600_0000, "task line"))
        assert _adopt_layout_derivations(X86_32, syms, _I386_SHIFT, run) == {}
        assert syms == {}

    def test_the_derived_pgd_fills_swapper_pg_dir_when_no_dtb_name_exists(self) -> None:
        syms: dict[str, int] = {}
        adopted = _adopt_layout_derivations(X86_32, syms, _I386_SHIFT, _run(pgd_va=0xC5B0_0000))
        assert syms == {"swapper_pg_dir": 0xC5B0_0000 - _I386_SHIFT}
        assert adopted["swapper_pg_dir"]["address"] == 0xC5B0_0000 - _I386_SHIFT
        assert adopted["swapper_pg_dir"]["evidence"] == (
            "page-table root derived from init_mm+0x24 at runtime VA 0xc5b00000"
        )

    def test_a_data_side_root_says_where_it_came_from(self) -> None:
        syms: dict[str, int] = {}
        run = _run(pgd_va=0xC5B0_0000, root_source=DATA_SIDE_ROOT_LABEL)
        adopted = _adopt_layout_derivations(X86_32, syms, _I386_SHIFT, run)
        assert adopted["swapper_pg_dir"]["evidence"] == (
            "page-table root derived from init_mm.pgd-shaped data word at runtime VA 0xc5b00000"
        )

    def test_a_dtb_name_in_the_table_keeps_the_derived_pgd_out(self) -> None:
        syms = {"swapper_pg_dir": 0xC1B0_0000}
        assert _adopt_layout_derivations(X86_32, syms, _I386_SHIFT, _run(pgd_va=0xC5B0_0000)) == {}
        assert syms == {"swapper_pg_dir": 0xC1B0_0000}

    def test_the_record_carries_the_synthesised_map_only_when_non_empty(self) -> None:
        result = _result()
        run = MagicMock(claims=(), derived=(), walker_report=MagicMock(derived_pgd_va=None))
        run.to_metadata.return_value = {}
        banner = {"linux_banner": {"address": 1, "evidence": "e"}}
        record = _record_layout_run(result, X86_32, {}, 0, run, banner)
        assert record["synthesised_symbols"] == banner
        assert result.metadata[LAYOUT_TYPES_KEY] is record
        assert "synthesised_symbols" not in _record_layout_run(result, X86_32, {}, 0, run, {})


class TestRunNoBtfLegsClassesMap:
    """The no-BTF leg's own class map reaches the rung and the per-CPU frame step."""

    def test_the_run_hands_its_classes_map_to_the_rung_and_the_percpu_step(self) -> None:
        """Source inspection: the map the rung fills is the one the per-CPU step settles."""
        run = next(
            node
            for node in ast.walk(ast.parse(inspect.getsource(no_btf_stage)))
            if isinstance(node, ast.FunctionDef) and node.name == "_run_no_btf_legs"
        )
        calls = {
            node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id: node
            for node in ast.walk(run)
            if isinstance(node, ast.Call) and isinstance(node.func, (ast.Attribute, ast.Name))
        }
        merged = next(k.value for k in calls["_merge_ksymtab"].keywords if k.arg == "classes")
        settled = calls["_resolve_percpu_frame"].args[3]
        assert isinstance(merged, ast.Name) and isinstance(settled, ast.Name)
        assert merged.id == settled.id == "classes"
