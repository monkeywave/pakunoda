"""Tests for what the synthesis advertises, and which refusals it reports.

Both pin the same defect, which was found by review rather than by a failing
test because nothing asserted on it. `pipeline.py` decided whether to run the
data-symbol synthesis at all, and which refusals were worth reporting, from a
literal set of five names written at the call site. The synthesis then learned
three more -- ``net_namespace_list``, ``socket_file_ops``,
``sockfs_dentry_operations`` -- and the literal was not updated. The result was
silent on both counts: every refusal about the new three was dropped, and on any
dump whose kallsyms happened to carry the older five the synthesis never ran.

So the advertised set now lives with the code that produces it, and the
fingerprint half of it is derived from the signatures rather than restated.
"""

from __future__ import annotations

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.constants import PLUGIN_REQUIRED_SYMBOLS, VOL3_REQUIRED_SYMBOLS
from pakunoda.data_symbols import (
    SYNTHESIZABLE_SYMBOLS,
    _report_refusal,
    synthesize_data_symbols,
)
from pakunoda.init_task import InitTaskResult
from pakunoda.recovery.fingerprints import TABLE_SIGNATURES

# The stub and BTF builder already exist for the pointer-following tests;
# reuse them rather than laying out a second synthetic address space.
from tests.unit.test_pipeline_pointer_following import _build_btf_table, _StubDump

_REFUSAL = "'thing' was withheld, not merely absent: reasons."


class TestSynthesizableSymbols:
    """The advertised set must not drift from what the module can produce."""

    @pytest.mark.parametrize(
        "signature", TABLE_SIGNATURES, ids=lambda s: s.symbol,
    )
    def test_every_table_signature_is_advertised(self, signature: object) -> None:
        """Adding a table entry cannot silently fail to reach the caller."""
        assert signature.symbol in SYNTHESIZABLE_SYMBOLS  # type: ignore[attr-defined]

    def test_covers_every_sockstat_symbol(self) -> None:
        """The three symbols Vol3 sockstat fetches unconditionally."""
        sockstat = {
            name for name, plugin in PLUGIN_REQUIRED_SYMBOLS.items()
            if plugin == "linux.sockstat"
        }
        assert not sockstat - SYNTHESIZABLE_SYMBOLS

    def test_advertises_nothing_volatility_does_not_want(self) -> None:
        """A name here that no plugin needs would make the synthesis run for it."""
        assert not SYNTHESIZABLE_SYMBOLS - set(VOL3_REQUIRED_SYMBOLS)


class TestReportRefusal:
    """One gate, because three hand-written copies is how one of them drifts."""

    def test_reports_when_the_caller_wanted_the_symbol(self) -> None:
        sink: list[str] = []
        _report_refusal(sink, {"modules"}, "modules", _REFUSAL)
        assert sink == [_REFUSAL]

    def test_stays_silent_when_the_caller_already_has_it(self) -> None:
        """Every scan runs whether or not kallsyms answered; only reporting is gated.

        Telling a caller that the symbol it already holds was withheld is a
        false alarm about a working profile.
        """
        sink: list[str] = []
        _report_refusal(sink, {"init_mm"}, "modules", _REFUSAL)
        assert sink == []

    def test_reports_everything_when_no_set_was_given(self) -> None:
        sink: list[str] = []
        _report_refusal(sink, None, "modules", _REFUSAL)
        assert sink == [_REFUSAL]

    def test_without_a_sink_it_is_a_no_op(self) -> None:
        _report_refusal(None, None, "modules", _REFUSAL)  # must not raise


class TestFingerprintsReachTheSink:
    """The glue between `synthesize_data_symbols` and the table fingerprints.

    Driven through the public function rather than by calling
    `_fingerprint_tables` directly, because what is being pinned is the wiring:
    the recovery is skipped entirely unless the caller supplies the symbol
    table, and its refusals have to reach the same sink every other refusal
    here uses.

    `_etext` is deliberately absent from the tables below, so the recovery
    declines before it touches the dump. That keeps the fixture honest -- the
    stub has no `scan_pattern` -- and it exercises exactly the branch a
    `CONFIG_KALLSYMS_ALL=n` kernel with no recovered `_etext` would take.
    """

    @staticmethod
    def _synthesize(
        symbols: dict[str, int] | None,
        needed: set[str] | None = None,
    ) -> list[str]:
        """Run the synthesis over a stub and return what reached the sink."""
        arch = X86_64Arch()
        delta = 0xFFFF_FFFF_8000_0000
        sink: list[str] = []
        synthesize_data_symbols(
            _StubDump(data=b"\x00" * 0x2000),
            arch,
            InitTaskResult(va=delta + 0x1000, phys=0x1000, va_to_pa_delta=delta),
            0,
            _build_btf_table([]),
            warning_sink=sink,
            needed=needed,
            symbols=symbols,
        )
        return sink

    def test_no_symbol_table_means_no_fingerprinting(self) -> None:
        """The parameter is optional, and omitting it must skip the recovery."""
        assert self._synthesize(None) == []

    def test_a_refusal_reaches_the_sink(self) -> None:
        sink = self._synthesize({"init_task": 0xFFFF_FFFF_8100_0000})
        assert any("socket_file_ops" in w for w in sink)
        assert any("'_etext' is absent" in w for w in sink)

    def test_every_signature_reports_its_own_refusal(self) -> None:
        """One message per target, so a reader learns which one was refused."""
        sink = self._synthesize({"init_task": 0xFFFF_FFFF_8100_0000})
        for signature in TABLE_SIGNATURES:
            assert any(signature.symbol in w for w in sink), signature.symbol

    def test_a_caller_that_wanted_none_of_them_hears_nothing(self) -> None:
        """The recovery runs regardless; only the reporting is gated."""
        sink = self._synthesize(
            {"init_task": 0xFFFF_FFFF_8100_0000}, needed={"init_files"},
        )
        assert not any(s.symbol in w for s in TABLE_SIGNATURES for w in sink)
