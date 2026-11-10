"""Surfacing a ``modules`` symbol the synthesis deliberately withheld.

``_scan_for_modules_list`` accepts a candidate only when the whole ring reads as
``struct module``. On current kernels those structs live in the module's own
vmalloc image, which the kernel-image and linear-map translations available to
the scan cannot reach, so every candidate fails to prove itself and the scan
declines. That refusal is correct -- the alternative, emitting the nearest
unproven candidate, is what made Volatility walk ``ftrace_events`` and report
1293 trace events as loaded modules.

What was wrong is that the refusal was invisible: the returned dict simply had
no ``modules`` key, which reads exactly like a symbol nobody looked for, and the
only trace was a log line. These tests pin the warning that now reaches the
caller, and the one case where it must stay silent.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

if TYPE_CHECKING:
    from collections.abc import Collection

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.config import PakunodaConfig
from pakunoda.core.pagetable import PageTableWalker
from pakunoda.generators.isf_validator import ValidationResult
from pakunoda.init_task import InitTaskResult
from pakunoda.parsers.btf.kinds import BTFKind
from pakunoda.parsers.btf.parser import BTFMember, BTFType, BTFTypeTable
from pakunoda.pipeline import Pipeline, PipelineResult
from pakunoda.symbol_synthesis.entry import synthesize_data_symbols
from pakunoda.symbol_synthesis.modules import (
    MODULES_NO_BTF_WARNING,
    MODULES_UNREACHABLE_WARNING,
    MODULES_WITHHELD_WARNING,
)
from tests.conftest import (
    banner_result,
    btf_result,
    kallsyms_result,
    mock_dump_context,
    mock_type_store,
    mock_type_table,
)

# The ring fixtures already exist for the validation tests; reuse them rather
# than laying out a second synthetic module list.
from tests.unit.test_data_symbols_module_ring import (
    _DELTA,
    _MOD_LIST_OFF,
    _MOD_NAME_OFF,
    _SCAN_INIT_TASK_PHYS,
    _SCAN_SENTINEL_PHYS,
    _build_decoy_dump,
    _StubDump,
)

_INIT_TASK = InitTaskResult(
    va=_SCAN_INIT_TASK_PHYS + _DELTA,
    phys=_SCAN_INIT_TASK_PHYS,
    va_to_pa_delta=_DELTA,
)


def _btf_with_module() -> BTFTypeTable:
    """The minimum BTF that lets the ``modules`` scan run: ``list`` and ``name``."""
    void = BTFType(id=0, kind=BTFKind.VOID, name="", size=0, members=[])
    module = BTFType(
        id=1,
        kind=BTFKind.STRUCT,
        name="module",
        size=0,
        members=[
            BTFMember(name="list", type_id=0, bit_offset=_MOD_LIST_OFF * 8),
            BTFMember(name="name", type_id=0, bit_offset=_MOD_NAME_OFF * 8),
        ],
    )
    return BTFTypeTable([void, module])


def _btf_without_module() -> BTFTypeTable:
    """BTF that cannot locate the fields, so the scan is never attempted."""
    return BTFTypeTable([BTFType(id=0, kind=BTFKind.VOID, name="", size=0, members=[])])


def _synthesize(
    dump: _StubDump,
    *,
    btf: BTFTypeTable | None = None,
    sink: list[str] | None = None,
) -> dict[str, int]:
    """Run the synthesis over the ring fixtures' layout, KASLR shift 0.

    ``needed`` names ``modules`` alone, which is what every test in this file
    is about. These fixtures are a bare ring with no `nsproxy` chain, so other
    recoveries legitimately refuse too, and without the filter the sink would
    collect their refusals as well -- turning "the decision warns once" into an
    assertion about how many *other* symbols happen to be unrecoverable here.
    Naming the one symbol under test is also what a caller missing exactly
    ``modules`` would pass, so it models production rather than dodging it.
    """
    return synthesize_data_symbols(
        dump,
        X86_64Arch(),
        _INIT_TASK,
        0,
        btf if btf is not None else _btf_with_module(),
        warning_sink=sink,
        needed={"modules"},
    )


class TestDeclinedModulesReachesTheSink:
    """A decision to withhold must be reportable, not just loggable."""

    def test_a_declined_scan_warns(self) -> None:
        """The decoy ring is rejected, and the rejection is now visible.

        The verdict is the *unreachable* variant rather than the plain one, and
        correctly so: this fixture has no page tables and no ``swapper_pg_dir``,
        so no walk could be verified. The scan still ran and still rejected the
        decoy, but it could not have read a ``struct module`` in vmalloc if one
        had been there, and the warning now says which of those two happened.
        """
        sink: list[str] = []
        syms = _synthesize(_build_decoy_dump([b"kworker/0:1"]), sink=sink)

        assert "modules" not in syms
        assert sink == [MODULES_UNREACHABLE_WARNING]

    def test_a_declined_scan_with_a_verified_walk_warns_the_other_way(self) -> None:
        """With a walk available, "nothing provable" is the whole finding.

        The walker is never consulted here -- every address in this fixture is
        in the direct map -- so what is under test is only which verdict the
        refusal reports, not the walk itself.
        """
        sink: list[str] = []
        walker = PageTableWalker(
            dump=_build_decoy_dump([b"kworker/0:1"]),
            fmt=X86_64Arch().paging_format(),
            pgd_phys=0x1000,
            endian="<",
        )
        with patch(
            "pakunoda.symbol_synthesis.translation._build_verified_walker", return_value=walker
        ):
            syms = _synthesize(_build_decoy_dump([b"kworker/0:1"]), sink=sink)

        assert "modules" not in syms
        assert sink == [MODULES_WITHHELD_WARNING]

    def test_the_decision_warns_once_not_once_per_candidate(self) -> None:
        """The scan rejects every candidate in the window for one reason."""
        sink: list[str] = []
        _synthesize(_build_decoy_dump([b"initcall_finish", b"\xd8\x1e@\xf0"]), sink=sink)

        assert len(sink) == 1

    def test_a_successful_scan_warns_about_nothing(self) -> None:
        """The contrast case: a proven ring yields the symbol and no warning."""
        sink: list[str] = []
        syms = _synthesize(_build_decoy_dump([b"nf_tables", b"snd-hda-intel"]), sink=sink)

        assert syms["modules"] == _SCAN_SENTINEL_PHYS + _DELTA
        assert sink == []

    def test_a_scan_that_never_ran_says_so(self) -> None:
        """Without ``struct module`` in BTF nothing was withheld -- or attempted.

        It used to say nothing at all, which reads identically to a scan that
        ran and rejected every candidate. Those are different findings about a
        dump: one means "this kernel has no module list where we looked", the
        other means "we had no way to look". Roadmap R26.
        """
        sink: list[str] = []
        _synthesize(_build_decoy_dump([b"kworker/0:1"]), btf=_btf_without_module(), sink=sink)

        assert sink == [MODULES_NO_BTF_WARNING]
        assert "was not attempted" in sink[0]

    def test_the_sink_is_optional(self) -> None:
        """Callers that do not want the verdict must still get the symbols."""
        syms = _synthesize(_build_decoy_dump([b"nf_tables"]))

        assert syms["modules"] == _SCAN_SENTINEL_PHYS + _DELTA

    def test_declining_without_a_sink_does_not_raise(self) -> None:
        syms = _synthesize(_build_decoy_dump([b"kworker/0:1"]))

        assert "modules" not in syms

    def test_the_wording_says_withheld_rather_than_missing(self) -> None:
        """A reader has to be able to tell a refusal from a failed search."""
        assert "modules" in MODULES_WITHHELD_WARNING
        assert "withheld" in MODULES_WITHHELD_WARNING
        assert "not merely absent" in MODULES_WITHHELD_WARNING


class TestPipelineSurfacesTheDecision:
    """The sink is worthless unless ``_execute`` copies it onto the result."""

    @staticmethod
    def _decline(
        *_args: Any,
        warning_sink: list[str] | None = None,
        needed: Collection[str] | None = None,
        **_kwargs: Any,
    ) -> dict[str, int]:
        """Stand in for a synthesis whose ``modules`` scan declined.

        Honours *needed* because the real function does. The decision moved
        into the callee when `init_mm` gained a withdrawal warning of its own:
        gating in `_execute` meant suppressing one refusal by passing no sink
        at all, which suppressed every other refusal with it.
        """
        if warning_sink is not None and (needed is None or "modules" in needed):
            warning_sink.append(MODULES_WITHHELD_WARNING)
        return {"init_files": 0xFFFF_FFFF_8400_0000}

    def _run(self, kallsyms_symbols: dict[str, int]) -> PipelineResult:
        with (
            patch("pakunoda.pipeline.MemoryDump") as mock_dump,
            patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
            patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
            patch("pakunoda.pipeline_stages.btf.BTFScanner") as mock_btf,
            patch("pakunoda.pipeline_stages.btf.BTFParser") as mock_parser,
            patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner") as mock_kallsyms,
            patch("pakunoda.pipeline.ISFGenerator") as mock_generator,
            patch("pakunoda.pipeline_stages.emit.validate_isf") as mock_validate,
            patch(
                "pakunoda.pipeline_stages.synthesis_stage.compute_banner_va",
                return_value=0xFFFF_FFFF_8100_0000,
            ),
            patch(
                "pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va",
                return_value=InitTaskResult(
                    va=0xFFFF_FFFF_8200_0000,
                    phys=0x200_0000,
                    va_to_pa_delta=0xFFFF_FFFF_8000_0000,
                ),
            ),
            patch(
                "pakunoda.pipeline_stages.synthesis_stage.synthesize_data_symbols",
                side_effect=self._decline,
            ),
        ):
            mock_dump.return_value = mock_dump_context()
            mock_banner.return_value.scan.return_value = [banner_result()]
            mock_dtb.return_value.can_run.return_value = False
            mock_btf.return_value.scan.return_value = [btf_result()]
            mock_parser.return_value.parse.return_value = mock_type_table()
            mock_kallsyms.return_value.can_run.return_value = True
            mock_kallsyms.return_value.scan.return_value = [
                kallsyms_result(symbols=dict(kallsyms_symbols))
            ]
            mock_generator.return_value.generate.return_value = mock_type_store()
            mock_validate.return_value = ValidationResult(is_valid=True)

            return Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))

    def test_a_withheld_modules_symbol_becomes_a_result_warning(self) -> None:
        """`modules` is missing from kallsyms, so the refusal is news."""
        result = self._run({"_stext": 0xFFFF_FFFF_8100_0000})

        assert MODULES_WITHHELD_WARNING in result.warnings

    def test_the_warning_is_not_repeated(self) -> None:
        result = self._run({"_stext": 0xFFFF_FFFF_8100_0000})

        assert result.warnings.count(MODULES_WITHHELD_WARNING) == 1

    def test_no_warning_when_kallsyms_already_supplied_modules(self) -> None:
        """The scan runs regardless; a symbol the run has was not withheld."""
        result = self._run(
            {
                "_stext": 0xFFFF_FFFF_8100_0000,
                "modules": 0xFFFF_FFFF_8300_0000,
            }
        )

        assert MODULES_WITHHELD_WARNING not in result.warnings
