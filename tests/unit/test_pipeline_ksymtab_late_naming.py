"""N5-12 part (i): giving the ``__ksymtab`` carve an image delta on text-only images.

On a ``CONFIG_KALLSYMS_ALL=n`` image the export table is the one other source
of ``init_task``, and on the no-BTF branch the carve runs before the vmcoreinfo
note is merged. Measured on 2026-10-18: Debian 10 i686 4.19, S2 6.8 x86_64 and
Debian 12 arm64 6.1 all located their table and named nothing. Two routes close
that, pinned here at the wiring: a port whose delta is fixed at build time (i386,
``PAGE_OFFSET``) hands it to the carve at its own rung (`_carve_image_delta`,
`_image_delta_candidates`), and a port whose delta is a boot fact names the
located table once the note arrives (`_name_ksymtab_late`). The layout leg's
decline then says what the carve did (`_ksymtab_carve_state`).
"""

from __future__ import annotations

import ast
import inspect
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

from pakunoda import pipeline as pipeline_module
from pakunoda.arch.registry import AARCH64, X86_32, X86_64
from pakunoda.config import PakunodaConfig
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.errors import PakunodaError
from pakunoda.pipeline import (
    KSYMTAB_ADOPTED_KEY,
    KSYMTAB_PROVENANCE,
    LAYOUT_TYPES_KEY,
    Pipeline,
    PipelineResult,
    _image_delta_candidates,
)
from pakunoda.pipeline_stages.kaslr import _carve_image_delta
from pakunoda.pipeline_stages.kernel_tables import (
    KSYMTAB_LATE_NAMING_DECLINED,
    _ksymtab_carve_inputs,
    _late_naming_delta,
    _name_ksymtab_late,
    _timed_late_naming,
)
from pakunoda.pipeline_stages.layout_leg import (
    _adopt_layout_derivations,
    _InitTaskPlacement,
    _ksymtab_carve_state,
    _record_layout_run,
    _settled_banner_va,
    _synthesise_layout_banner,
)
from pakunoda.recovery.ksymtab import LAYOUT_PREL32_V3, KsymtabFacts
from pakunoda.recovery.layout.derived import Derivation

if TYPE_CHECKING:
    from collections.abc import Mapping

_PAGE_OFFSET = 0xC000_0000
#: The CentOS capture's measured note: ``phys_base`` 0x13c400000, so x86_64's
#: delta is ``0xffffffff80000000 - 0x13c400000``.
_PHYS_BASE = 5305794560
_NOTE_DELTA = 0xFFFF_FFFE_43C0_0000
_CONFIG = PakunodaConfig()


def _note(*, kernel_offset: int = 0) -> VMCoreinfoFacts:
    """A merged note publishing ``phys_base`` and the given ``KERNELOFFSET``."""
    return VMCoreinfoFacts(
        osrelease="6.8.12",
        kernel_offset=kernel_offset,
        symbols={},
        numbers={"phys_base": _PHYS_BASE},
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
    return KsymtabFacts(
        symbols=symbols or {},
        entry_count=entry_count,
        layout=LAYOUT_PREL32_V3,
        strings_start=0x1000,
        strings_end=0x1800,
        table_start=0x4000,
        va_pa_delta=va_pa_delta,
    )


def _result(
    *, note: VMCoreinfoFacts | None = None, facts: KsymtabFacts | None = None
) -> PipelineResult:
    result = PipelineResult(kernel_version="6.8.12")
    result.vmcoreinfo = note
    result.ksymtab = facts
    return result


class TestFixedImageDeltaReachesTheCarve:
    """i386 names at its own rung; x86_64 keeps waiting for the note."""

    def test_the_note_delta_wins_when_it_is_usable(self) -> None:
        result = _result(note=_note())
        assert _carve_image_delta(result, X86_64, 0) == _NOTE_DELTA

    def test_the_build_time_delta_stands_in_without_a_note(self) -> None:
        assert _carve_image_delta(_result(), X86_32, 0) == _PAGE_OFFSET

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
        inputs = _ksymtab_carve_inputs(_result(), X86_32, 0x400_0000, None)
        assert inputs["va_pa_delta"] == _PAGE_OFFSET


class TestImageDeltaCandidates:
    """The layout leg validates every delta, so the fixed one is one more to try."""

    def test_the_fixed_delta_is_a_candidate_after_the_note_and_before_the_banner(self) -> None:
        result = _result(facts=_located(va_pa_delta=0x1111))
        with patch("pakunoda.pipeline.settled_banner_phys", return_value=0x200):
            deltas = _image_delta_candidates(result, X86_32, {"linux_banner": 0xC000_0300}, 0)
        assert deltas == [0x1111, _PAGE_OFFSET, 0xC000_0100]

    def test_a_fixed_delta_equal_to_another_candidate_is_listed_once(self) -> None:
        result = _result(facts=_located(va_pa_delta=_PAGE_OFFSET))
        assert _image_delta_candidates(result, X86_32, {}, 0) == [_PAGE_OFFSET]

    def test_a_port_without_a_fixed_delta_adds_nothing(self) -> None:
        assert _image_delta_candidates(_result(), X86_64, {}, 0) == []


class TestLateNamingDelta:
    """Only a located, unnamed, delta-free table is named late, and only under a usable note."""

    def test_a_located_table_and_a_usable_note_give_the_note_delta(self) -> None:
        result = _result(note=_note(), facts=_located())
        assert _late_naming_delta(result, X86_64, 0) == _NOTE_DELTA

    def test_no_carve_means_nothing_to_name(self) -> None:
        assert _late_naming_delta(_result(note=_note()), X86_64, 0) is None

    def test_an_empty_table_is_not_named(self) -> None:
        result = _result(note=_note(), facts=_located(entry_count=0))
        assert _late_naming_delta(result, X86_64, 0) is None

    def test_a_named_table_is_left_alone(self) -> None:
        result = _result(note=_note(), facts=_located(symbols={"init_task": 1}))
        assert _late_naming_delta(result, X86_64, 0) is None

    def test_a_refused_delta_is_not_retried(self) -> None:
        result = _result(note=_note(), facts=_located(va_pa_delta=0x1234))
        assert _late_naming_delta(result, X86_64, 0) is None

    def test_no_note_means_no_delta(self) -> None:
        assert _late_naming_delta(_result(facts=_located()), X86_64, 0) is None


def _namer(named: KsymtabFacts | None, reason: str | None = None) -> MagicMock:
    return MagicMock(return_value=(named, reason))


def _late(result: PipelineResult, symbols: dict[str, int], namer: Any) -> None:
    _name_ksymtab_late(
        result,
        MagicMock(),
        X86_64,
        _CONFIG,
        symbols,
        0,
        classes={},
        namer=namer,
    )


class TestNameKsymtabLate:
    def test_success_replaces_the_facts_adopts_and_rewrites_the_record(self) -> None:
        result = _result(note=_note(), facts=_located())
        result.metadata[KSYMTAB_ADOPTED_KEY] = {"symbols": [], "entry_count": 2124}
        named = _located(
            symbols={"init_task": 0xFFFF_FFFF_8260_0000, "printk": 0xFFFF_FFFF_8100_0000},
            va_pa_delta=_NOTE_DELTA,
        )
        symbols = {"printk": 0xFFFF_FFFF_8100_0000}
        namer = _namer(named)
        _late(result, symbols, namer)
        assert result.ksymtab is named
        assert symbols["init_task"] == 0xFFFF_FFFF_8260_0000
        record = result.metadata[KSYMTAB_ADOPTED_KEY]
        assert record["symbols"] == ["init_task"]
        assert record["provenance"] == KSYMTAB_PROVENANCE
        assert "ksymtab_naming" in result.timings
        assert namer.call_args.kwargs["va_pa_delta"] == _NOTE_DELTA

    def test_a_precondition_miss_never_calls_the_namer(self) -> None:
        namer = _namer(None)
        result = _result(facts=_located())
        _late(result, {}, namer)
        namer.assert_not_called()
        assert "ksymtab_naming" not in result.timings
        assert result.warnings == []

    def test_a_refusal_keeps_the_located_facts_and_warns_once(self) -> None:
        located = _located()
        result = _result(note=_note(), facts=located)
        _late(result, {}, _namer(None, "no table"))
        assert result.ksymtab is located
        assert result.warnings == [KSYMTAB_LATE_NAMING_DECLINED.format("no table")]
        assert KSYMTAB_ADOPTED_KEY not in result.metadata

    def test_a_naming_that_comes_back_empty_is_a_refusal(self) -> None:
        located = _located()
        result = _result(note=_note(), facts=located)
        _late(result, {}, _namer(_located(va_pa_delta=_NOTE_DELTA), "floor"))
        assert result.ksymtab is located
        assert result.warnings == [KSYMTAB_LATE_NAMING_DECLINED.format("floor")]

    def test_the_pipeline_wrapper_hands_over_the_real_namer(self) -> None:
        with (
            patch("pakunoda.pipeline._kernel_tables_stage._name_ksymtab_late") as late,
            patch("pakunoda.pipeline.name_located_ksymtab") as namer,
        ):
            Pipeline._name_ksymtab_late(
                _result(),
                MagicMock(),
                X86_64,
                _CONFIG,
                {},
                0,
                {},
            )
        assert late.call_args.kwargs["namer"] is namer


class TestTimedLateNaming:
    def test_a_read_error_is_a_refusal_carrying_its_message(self) -> None:
        result = _result(facts=_located())
        namer = MagicMock(side_effect=PakunodaError("short read"))
        assert _timed_late_naming(
            result,
            MagicMock(),
            X86_64,
            _CONFIG,
            _NOTE_DELTA,
            0,
            namer,
        ) == (None, "short read")
        assert "ksymtab_naming" in result.timings

    def test_the_namer_gets_the_runs_release_and_located_facts(self) -> None:
        located = _located()
        result = _result(facts=located)
        namer = _namer(None)
        _timed_late_naming(result, MagicMock(), X86_64, _CONFIG, _NOTE_DELTA, 0x200, namer)
        args, kwargs = namer.call_args
        assert args[3] is located
        assert kwargs["kaslr_shift"] == 0x200
        assert kwargs["version_hint"] == "6.8.12"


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


def _banner_result(*, banner_phys: int = _BANNER_PHYS) -> PipelineResult:
    """A run whose settled banner sits at *banner_phys*, as the scanner reports it."""
    result = PipelineResult(kernel_version="4.19.0-12-686")
    result.banner_bytes = _BANNER
    result.scan_results = [ScanResult(banner_phys, "linux_banner", 0.9, (), "banner", data=_BANNER)]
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
        assert _synthesise(_banner_result(banner_phys=0x10), syms, runtime) == {}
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
        result = _banner_result()
        log_buf_copy = ScanResult(0x0560_1000, "linux_banner", 0.9, (), "banner", data=_BANNER)
        result.scan_results.append(log_buf_copy)
        result.banner_phys = _BANNER_PHYS
        syms: dict[str, int] = {}
        _synthesise(result, syms, {})
        assert syms["linux_banner"] == _BANNER_PHYS + _PAGE_OFFSET - _I386_SHIFT

    def test_no_settled_banner_adds_nothing(self) -> None:
        result = _banner_result()
        result.scan_results.append(
            ScanResult(0x0560_1000, "linux_banner", 0.9, (), "banner", data=_BANNER)
        )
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


def _run(*derived: Derivation, pgd_va: int | None = None) -> Any:
    """A `LayoutLegRun` stand-in carrying only what the adoption reads."""
    return MagicMock(derived=derived, walker_report=MagicMock(derived_pgd_va=pgd_va))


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


class TestSettledBannerVa:
    """The link-frame VA of the settled banner copy, or 0."""

    def test_no_settled_copy_is_zero(self) -> None:
        result = PipelineResult(kernel_version="4.19.0-12-686")
        assert _settled_banner_va(result, X86_32, _I386_SHIFT, 0x0560_0000, _PAGE_OFFSET) == 0

    def test_the_settled_copy_maps_through_the_delta_into_the_link_frame(self) -> None:
        va = _settled_banner_va(_banner_result(), X86_32, _I386_SHIFT, 0x0560_0000, _PAGE_OFFSET)
        assert va == _BANNER_PHYS + _PAGE_OFFSET - _I386_SHIFT

    def test_a_copy_outside_the_image_window_is_zero(self) -> None:
        result = _banner_result(banner_phys=0x10)
        assert _settled_banner_va(result, X86_32, _I386_SHIFT, 0x0560_0000, _PAGE_OFFSET) == 0

    def test_only_the_settled_copy_is_offered(self) -> None:
        result = _banner_result()
        result.scan_results.append(
            ScanResult(0x0300_0000, "linux_banner", 0.5, (), "banner", data=_BANNER)
        )
        with (
            patch(
                "pakunoda.pipeline_stages.layout_leg.settled_banner_phys", return_value=_BANNER_PHYS
            ),
            patch(
                "pakunoda.pipeline_stages.layout_leg.compute_banner_va", return_value=1
            ) as compute,
        ):
            _settled_banner_va(result, X86_32, _I386_SHIFT, 0x0560_0000, _PAGE_OFFSET)
        offered = compute.call_args.args[0]
        assert [hit.offset for hit in offered] == [_BANNER_PHYS]
        assert compute.call_args.args[2].va_to_pa_delta == _PAGE_OFFSET


class TestLateNamingInTheTypeLegs:
    """N5-12: ``_no_btf_type_legs`` names the located table before either type leg reads it."""

    def _type_legs(self, arch: Any, classes: dict[str, Any] | None) -> MagicMock:
        owner = MagicMock()
        owner._try_vmcoreinfo_types.return_value = True
        clock = MagicMock()
        owner.attach_mock(clock.begin, "begin")
        assert (
            Pipeline._no_btf_type_legs(
                owner,
                MagicMock(),
                arch,
                _CONFIG,
                _result(),
                clock,
                {},
                0,
                classes,
            )
            is True
        )
        return owner

    def test_naming_runs_before_the_vmcoreinfo_type_leg(self) -> None:
        owner = self._type_legs(X86_64, {"init_task": "data"})
        order = [name for name, _, _ in owner.mock_calls]
        assert order.index("_name_ksymtab_late") < order.index("begin")
        assert order.index("begin") < order.index("_try_vmcoreinfo_types")

    def test_the_classes_map_is_passed_through(self) -> None:
        classes = {"init_task": "data"}
        owner = self._type_legs(X86_64, classes)
        assert owner._name_ksymtab_late.call_args.args[-1] is classes

    def test_no_classes_map_becomes_an_empty_one(self) -> None:
        owner = self._type_legs(X86_64, None)
        assert owner._name_ksymtab_late.call_args.args[-1] == {}

    def test_no_architecture_skips_the_naming(self) -> None:
        owner = self._type_legs(None, {})
        owner._name_ksymtab_late.assert_not_called()
        owner._try_vmcoreinfo_types.assert_called_once()

    def test_the_run_hands_its_ksymtab_classes_map_to_the_type_legs(self) -> None:
        """Source inspection: the map the rung filled is the one the late naming reuses."""
        run = next(
            node
            for node in ast.walk(ast.parse(inspect.getsource(pipeline_module)))
            if isinstance(node, ast.FunctionDef) and node.name == "_run_no_btf_legs"
        )
        calls = {
            node.func.attr: node
            for node in ast.walk(run)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        }
        merged = next(k.value for k in calls["_merge_ksymtab"].keywords if k.arg == "classes")
        handed = calls["_no_btf_type_legs"].args[-1]
        assert isinstance(merged, ast.Name) and isinstance(handed, ast.Name)
        assert merged.id == handed.id == "classes"
