"""Unit tests for the lazy recovery of the kernel's own build options.

`generators.isf_validator.document_plugin_readiness` cannot tell "the kernel
was built without this plugin's subject" from "Pakunoda failed to extract it"
by reading a profile: both look like an absent symbol. The kernel's own
``.config``, which the image carries whenever ``CONFIG_IKCONFIG`` is set,
settles it -- and `Pipeline._recover_contract_config` goes and gets it.

The property under test throughout is *when* it goes. The sweep costs 3.8 s on
the 8.2 GB Pixel 7 image against a 33.7 s run, so it is paid only when the
answer could change a verdict. A healthy profile must not pay it.
"""

from __future__ import annotations

from typing import Any

import pytest

from pakunoda.config import PakunodaConfig
from pakunoda.core.scan_result import ScanResult
from pakunoda.core.vol3_contract import PLUGIN_CONTRACTS
from pakunoda.pipeline import Pipeline, PipelineResult
from tests.conftest import isf as build_isf


def _multi_symbol_gated_contract() -> Any:
    """A ``CONFIG_``-gated contract with more than one symbol to gate on.

    Taken from the table rather than named, so this keeps testing the mechanism
    if the annotated set is ever revised. More than one symbol specifically,
    because the property below -- one present and one absent is a bad decode
    and not a build fact -- cannot be stated about a contract that names one.
    """
    for contract in PLUGIN_CONTRACTS.values():
        if contract.config_option and len(contract.symbols) > 1:
            return contract
    raise AssertionError("no multi-symbol contract carries a config_option")


def _isf_with(symbols: dict[str, Any]) -> dict[str, Any]:
    """A schema-valid ISF carrying *symbols*.

    Through the repo-wide `tests.conftest.isf` factory rather than a bare
    ``{"symbols": ...}``: the predicate under test reads one section today, and
    a two-key stub would go on passing if it started reading a second.
    """
    return build_isf(symbols=symbols)


class _CountingScanner:
    """Stands in for `KernelConfigScanner`, and counts being asked."""

    def __init__(self, *readings: dict[str, str], version: str | None = None) -> None:
        self.readings = readings
        self.version = version
        self.calls = 0

    def __call__(self) -> _CountingScanner:
        return self

    def scan(self, _dump: Any, _arch: Any, _config: Any) -> list[ScanResult]:
        self.calls += 1
        return [
            ScanResult(
                offset=index,
                scanner_name="kernel_config",
                confidence=1.0,
                evidence=("stub",),
                artifact_type="kernel_config",
                metadata=(
                    {"contract_config": dict(reading)}
                    if self.version is None
                    else {
                        "contract_config": dict(reading),
                        "config_kernel_version": self.version,
                    }
                ),
            )
            for index, reading in enumerate(self.readings)
        ]


@pytest.fixture
def scanner(monkeypatch: pytest.MonkeyPatch) -> _CountingScanner:
    stub = _CountingScanner({"CONFIG_VT": "n"})
    monkeypatch.setattr("pakunoda.pipeline.KernelConfigScanner", stub)
    return stub


class TestWhenTheConfigIsRead:
    def test_a_profile_carrying_every_symbol_never_pays_for_the_sweep(
        self, scanner: _CountingScanner
    ) -> None:
        result = PipelineResult()
        every_symbol = {
            name: {"address": 1}
            for contract in PLUGIN_CONTRACTS.values()
            for name in contract.symbols
        }

        Pipeline._recover_contract_config(
            result, None, _isf_with(every_symbol), PakunodaConfig()
        )

        assert scanner.calls == 0
        assert result.kernel_config is None

    def test_a_gated_subject_missing_entirely_is_worth_the_sweep(
        self, scanner: _CountingScanner
    ) -> None:
        result = PipelineResult()

        Pipeline._recover_contract_config(
            result, None, _isf_with({}), PakunodaConfig()
        )

        assert scanner.calls == 1
        assert result.kernel_config == {"CONFIG_VT": "n"}

    def test_a_partly_present_subject_is_not_a_build_fact(
        self, scanner: _CountingScanner
    ) -> None:
        """One symbol present and one absent is a bad decode, not CONFIG=n.

        Nothing to settle, so nothing is read -- the same all-or-nothing rule
        the checker applies, applied one layer earlier so the sweep is not paid
        to answer a question that would be refused anyway.
        """
        contract = _multi_symbol_gated_contract()
        # Every gated symbol but one: with no *other* contract's subject
        # wholly missing, the single half-present one is all that could ask
        # for the sweep, and it must not.
        symbols = {
            name: {"address": 1}
            for gated in PLUGIN_CONTRACTS.values()
            if gated.config_option
            for name in gated.symbols
        }
        del symbols[contract.symbols[-1]]
        result = PipelineResult()

        Pipeline._recover_contract_config(
            result, None, _isf_with(symbols), PakunodaConfig()
        )

        assert scanner.calls == 0
        assert result.kernel_config is None

    def test_the_sweep_is_timed_even_when_it_finds_nothing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stub = _CountingScanner()
        monkeypatch.setattr("pakunoda.pipeline.KernelConfigScanner", stub)
        result = PipelineResult()

        Pipeline._recover_contract_config(
            result, None, _isf_with({}), PakunodaConfig()
        )

        assert "contract_config" in result.timings
        assert result.kernel_config is None


class TestWhatIsBelieved:
    def test_two_blobs_that_agree_are_one_fact(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A page cache holds the same config several times over."""
        stub = _CountingScanner({"CONFIG_VT": "n"}, {"CONFIG_VT": "n"})
        monkeypatch.setattr("pakunoda.pipeline.KernelConfigScanner", stub)
        result = PipelineResult()

        Pipeline._recover_contract_config(
            result, None, _isf_with({}), PakunodaConfig()
        )

        assert result.kernel_config == {"CONFIG_VT": "n"}

    def test_two_blobs_that_disagree_decline_rather_than_pick(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An image holds every config its page cache happens to hold.

        A ``/boot/config-*`` for last week's build is perfectly self-consistent
        and says nothing about the running kernel, so ranking two readings
        would be inventing an oracle -- the same refusal `_escalation_claims`
        already makes.
        """
        stub = _CountingScanner({"CONFIG_VT": "n"}, {"CONFIG_VT": "y"})
        monkeypatch.setattr("pakunoda.pipeline.KernelConfigScanner", stub)
        result = PipelineResult()

        Pipeline._recover_contract_config(
            result, None, _isf_with({}), PakunodaConfig()
        )

        assert result.kernel_config is None


class TestWhichBlobsAreCredible:
    """A page cache holds configs that are not this kernel's.

    `_escalation_claims` states the problem for the architecture rung: a
    ``/boot/config-*`` left from the previously installed kernel is *perfectly
    self-consistent*, so no counting argument over the blobs can reach it and
    only its preamble betrays it. The same trap sits in front of this rung, and
    with worse consequences -- the only thing a recovered config does here is
    make a verdict kinder.
    """

    def test_a_blob_naming_another_kernel_is_dropped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stub = _CountingScanner({"CONFIG_VT": "n"}, version="5.15.0")
        monkeypatch.setattr("pakunoda.pipeline.KernelConfigScanner", stub)
        result = PipelineResult()
        result.kernel_version = "6.1.134-android14-11-g66e758f7d0c0"

        Pipeline._recover_contract_config(
            result, None, _isf_with({}), PakunodaConfig()
        )

        assert result.kernel_config is None

    def test_a_blob_naming_this_kernel_is_believed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Non-vacuity: the drop above is the preamble, not the stub."""
        stub = _CountingScanner({"CONFIG_VT": "n"}, version="6.1.134")
        monkeypatch.setattr("pakunoda.pipeline.KernelConfigScanner", stub)
        result = PipelineResult()
        result.kernel_version = "6.1.134-android14-11-g66e758f7d0c0"

        Pipeline._recover_contract_config(
            result, None, _isf_with({}), PakunodaConfig()
        )

        assert result.kernel_config == {"CONFIG_VT": "n"}

    def test_a_blob_with_no_preamble_is_kept(
        self, scanner: _CountingScanner
    ) -> None:
        """Silence is not a contradiction; only a *wrong* name disqualifies."""
        result = PipelineResult()
        result.kernel_version = "6.1.134-android14-11-g66e758f7d0c0"

        Pipeline._recover_contract_config(
            result, None, _isf_with({}), PakunodaConfig()
        )

        assert result.kernel_config == {"CONFIG_VT": "n"}


class TestTheSweepIsPaidOnce:
    """The architecture tier already sweeps for ``IKCFG_ST`` when it escalates.

    That is not a rare coincidence with this rung: a banner too thin to name an
    architecture is what forces escalation, and it is the same banner that
    leaves the readiness check without one. The Pixel 7 image is both.
    """

    def test_hits_left_by_the_arch_tier_are_reused(
        self, scanner: _CountingScanner
    ) -> None:
        result = PipelineResult()
        result.scan_results.append(
            ScanResult(
                offset=0,
                scanner_name="kernel_config",
                confidence=1.0,
                evidence=("escalation",),
                artifact_type="kernel_config",
                metadata={"contract_config": {"CONFIG_VT": "n"}},
            )
        )

        Pipeline._recover_contract_config(
            result, None, _isf_with({}), PakunodaConfig()
        )

        assert scanner.calls == 0
        assert result.kernel_config == {"CONFIG_VT": "n"}
        assert "contract_config" not in result.timings

    def test_an_unrelated_scan_result_does_not_count_as_a_config(
        self, scanner: _CountingScanner
    ) -> None:
        """Filtered on `artifact_type`, so a BTF hit cannot suppress the sweep."""
        result = PipelineResult()
        result.scan_results.append(
            ScanResult(
                offset=0,
                scanner_name="btf",
                confidence=1.0,
                evidence=("btf",),
                artifact_type="btf",
                metadata={},
            )
        )

        Pipeline._recover_contract_config(
            result, None, _isf_with({}), PakunodaConfig()
        )

        assert scanner.calls == 1
