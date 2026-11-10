"""What the pipeline does when it cannot compute a ``linux_banner`` VA.

`init_task.compute_banner_va` returns 0 when it finds no copy of the banner
inside the kernel image. Storing that 0 under ``linux_banner`` is worse than
storing nothing, and the reason is the merge discipline every tier below it
uses: `core.symbol_merge.adopt_gap_symbols` fills gaps by *name*, so the zero
makes the name look answered and the page-cache ``System.map`` tier -- which
does carry ``linux_banner``, it is an ordinary ``nm`` entry -- never gets to
supply the real one. `post_merge._check_and_omit_layout_anomalies` then deletes
the zero anyway, because 0 is not a kernel virtual address, and the profile
ends up with neither address.

Measured with ``{"linux_banner": 0}`` in hand, before the guard existed:
``adopt_gap_symbols`` adopted nothing, ``unsatisfied_required_symbols``
reported the name as satisfied, and ``omit_anomalous_symbols`` dropped it with
``not a kernel virtual address``.

The ``_emitted_symbols`` harness below stubs every scanner, the way the sibling
pipeline suites do, and reads the symbol table back out of the `ISFGenerator`
call -- the only place the assembled table is observable when the generator is
a stub.
"""

from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path
from typing import Any
from unittest.mock import patch

from pakunoda.config import PakunodaConfig
from pakunoda.generators.isf_validator import ValidationResult
from pakunoda.init_task import InitTaskResult
from pakunoda.pipeline import Pipeline
from pakunoda.pipeline_stages import merged_tiers
from pakunoda.pipeline_stages import post_merge as post_merge_stage
from tests.conftest import (
    banner_result,
    btf_result,
    kallsyms_result,
    mock_dump_context,
    mock_type_store,
    mock_type_table,
)

#: A real x86_64 kernel-image VA for ``linux_banner``, standing in for what a
#: stale ``/boot/System.map`` would supply.
_SYSTEM_MAP_BANNER_VA = 0xFFFFFFFF82352860

#: What kallsyms decoded. Deliberately without ``linux_banner``, which is the
#: only condition under which the synthesis block under test runs at all.
_KALLSYMS = {"_stext": 0xFFFFFFFF81000000}


def _keep_every_symbol(
    result: Any, dump: Any, arch: Any, symbols: dict[str, int], **_kwargs: Any
) -> dict[str, int]:
    """Stand in for `post_merge._check_and_omit_layout_anomalies`, dropping nothing."""
    return symbols


def _emitted_symbols(
    banner_va: int,
    *,
    system_map_banner: bool = False,
    keep_anomalies: bool = False,
) -> dict[str, int]:
    """The symbol table that reached `ISFGenerator`, for a given `compute_banner_va`.

    *system_map_banner* stands in for the lowest tier, the page-cache
    ``System.map`` merge, stubbed to adopt ``linux_banner`` gap-fill-only the
    way the real merge does.

    *keep_anomalies* disables the layout-anomaly gate. It is what isolates the
    store-site guard: measured, a zero stored under ``linux_banner`` is deleted
    a few steps later by that gate anyway, so with it running the "no zero
    reaches the generator" assertion holds whether or not the guard exists and
    proves nothing about the guard.
    """
    late: dict[str, int] = {"linux_banner": _SYSTEM_MAP_BANNER_VA} if system_map_banner else {}

    def _stub_system_map(
        result: Any, dump: Any, arch: Any, config: Any, symbols: dict[str, int]
    ) -> None:
        for name, address in late.items():
            symbols.setdefault(name, address)

    anomaly_gate = (
        patch.object(
            post_merge_stage,
            "_check_and_omit_layout_anomalies",
            _keep_every_symbol,
        )
        if keep_anomalies
        else nullcontext()
    )

    with (
        anomaly_gate,
        patch.object(merged_tiers, "_merge_page_cache_system_map", _stub_system_map),
        patch("pakunoda.pipeline.MemoryDump") as mock_dump,
        patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
        patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
        patch("pakunoda.pipeline_stages.btf.BTFScanner") as mock_btf,
        patch("pakunoda.pipeline_stages.btf.BTFParser") as mock_parser,
        patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner") as mock_kallsyms,
        patch("pakunoda.pipeline.ISFGenerator") as mock_generator,
        patch("pakunoda.pipeline_stages.emit.validate_isf") as mock_validate,
        patch("pakunoda.pipeline_stages.synthesis_stage.compute_banner_va", return_value=banner_va),
        patch(
            "pakunoda.pipeline_stages.synthesis_stage.synthesize_init_task_va",
            return_value=InitTaskResult(
                va=0xFFFF_FFFF_8200_0000,
                phys=0x200_0000,
                va_to_pa_delta=0xFFFF_FFFF_8000_0000,
            ),
        ),
        patch("pakunoda.pipeline_stages.synthesis_stage.synthesize_data_symbols", return_value={}),
    ):
        mock_dump.return_value = mock_dump_context()
        mock_banner.return_value.scan.return_value = [banner_result()]
        mock_dtb.return_value.can_run.return_value = False
        mock_btf.return_value.scan.return_value = [btf_result()]
        mock_parser.return_value.parse.return_value = mock_type_table()
        mock_kallsyms.return_value.can_run.return_value = True
        mock_kallsyms.return_value.scan.return_value = [kallsyms_result(symbols=dict(_KALLSYMS))]
        mock_generator.return_value.generate.return_value = mock_type_store()
        mock_validate.return_value = ValidationResult(is_valid=True)

        Pipeline().run(Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"))
        emitted: dict[str, int] = mock_generator.call_args.kwargs["symbols"] or {}
        return emitted


class TestAFailedBannerSynthesisStoresNothing:
    def test_a_zero_never_reaches_the_symbol_table(self) -> None:
        """With the layout-anomaly gate out of the way, so the guard is what is tested.

        Mutation-checked: with the gate left in, reverting the guard leaves
        this assertion passing -- the gate deletes the zero a few steps later
        for being no kernel virtual address, and the profile ends up without
        the symbol either way. The gate is disabled here so the assertion
        speaks about the store site and nothing else.
        """
        emitted = _emitted_symbols(0, keep_anomalies=True)

        assert "linux_banner" not in emitted

    def test_the_anomaly_gate_would_have_masked_that(self) -> None:
        """Belt and braces, and the reason the test above needs the gate off."""
        emitted = _emitted_symbols(0)

        assert "linux_banner" not in emitted

    def test_a_real_va_is_still_stored(self) -> None:
        """The control: the guard must not swallow a successful synthesis."""
        emitted = _emitted_symbols(_SYSTEM_MAP_BANNER_VA, keep_anomalies=True)

        assert emitted["linux_banner"] == _SYSTEM_MAP_BANNER_VA


class TestTheSystemMapTierIsNoLongerShadowed:
    """The behaviour the guard exists for, not just the absence of a zero."""

    def test_the_system_map_supplies_the_banner_a_failed_synthesis_could_not(
        self,
    ) -> None:
        emitted = _emitted_symbols(0, system_map_banner=True)

        assert emitted["linux_banner"] == _SYSTEM_MAP_BANNER_VA

    def test_a_successful_synthesis_still_wins_over_the_system_map(self) -> None:
        """Gap-fill-only, unchanged: the higher tier keeps its answer."""
        emitted = _emitted_symbols(0xFFFF_FFFF_8140_0000, system_map_banner=True)

        assert emitted["linux_banner"] == 0xFFFF_FFFF_8140_0000
