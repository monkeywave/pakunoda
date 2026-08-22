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

from typing import TYPE_CHECKING

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.constants import PLUGIN_REQUIRED_SYMBOLS, VOL3_REQUIRED_SYMBOLS
from pakunoda.data_symbols import (
    SYNTHESIZABLE_SYMBOLS,
    _RefusalReporter,
    synthesize_data_symbols,
)
from pakunoda.init_task import InitTaskResult
from pakunoda.recovery.fingerprints import TABLE_SIGNATURES

# The stub and BTF builder already exist for the pointer-following tests;
# reuse them rather than laying out a second synthetic address space.
from tests.unit.test_pipeline_pointer_following import _build_btf_table, _StubDump

if TYPE_CHECKING:
    from pakunoda.parsers.btf.parser import BTFTypeTable

_REFUSAL = "'thing' was withheld, not merely absent: reasons."


def _synthetic_address_space() -> tuple[_StubDump, X86_64Arch, InitTaskResult, BTFTypeTable]:
    """Build the synthetic x86_64 image the synthesis test classes below share.

    `TestFingerprintsReachTheSink` and `TestModuleKsetMaxSpanDerivation` each
    drive `synthesize_data_symbols` over the same well-formed, data-free image
    -- an all-zero stub dump, a fixed KASLR delta, `init_task` at a fixed
    physical address, and no BTF types -- and differ only in which keyword
    arguments they pass and what they assert on afterwards. Building it once
    here applies this file's own reuse policy (see the import comment above)
    to its own fixtures, not just to the ones borrowed from
    `test_pipeline_pointer_following`.
    """
    delta = 0xFFFF_FFFF_8000_0000
    return (
        _StubDump(data=b"\x00" * 0x2000),
        X86_64Arch(),
        InitTaskResult(va=delta + 0x1000, phys=0x1000, va_to_pa_delta=delta),
        _build_btf_table([]),
    )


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


class TestRefusalReporter:
    """One gate, because three hand-written copies is how one of them drifts."""

    def test_reports_when_the_caller_wanted_the_symbol(self) -> None:
        sink: list[str] = []
        _RefusalReporter(sink, {"modules"}).refuse("modules", _REFUSAL)
        assert sink == [_REFUSAL]

    def test_stays_silent_when_the_caller_already_has_it(self) -> None:
        """Every scan runs whether or not kallsyms answered; only reporting is gated.

        Telling a caller that the symbol it already holds was withheld is a
        false alarm about a working profile.
        """
        sink: list[str] = []
        _RefusalReporter(sink, {"init_mm"}).refuse("modules", _REFUSAL)
        assert sink == []

    def test_reports_everything_when_no_set_was_given(self) -> None:
        sink: list[str] = []
        _RefusalReporter(sink, None).refuse("modules", _REFUSAL)
        assert sink == [_REFUSAL]

    def test_without_a_sink_it_is_a_no_op(self) -> None:
        _RefusalReporter().refuse("modules", _REFUSAL)  # must not raise

    def test_a_withdrawal_is_reported_even_to_a_caller_that_has_the_symbol(
        self,
    ) -> None:
        """The one case that must ignore *needed*, and it says so by name.

        A withdrawal retracts a value this module already produced, so every
        caller has to hear it whatever it holds. That used to be expressed as
        ``needed=None`` at the call site -- lying about the caller's state to
        obtain an unconditional side effect, which gave ``needed=None`` two
        meanings and left the invariant living in a comment.
        """
        sink: list[str] = []
        _RefusalReporter(sink, {"something_else"}).withdraw("init_mm", _REFUSAL)
        assert sink == [_REFUSAL]


class TestRefusalSinkIsUnfiltered:
    """R24(b): the diagnostic channel must see what the warning channel hides.

    A reproduction gate runs these recoveries on dumps whose kallsyms already
    carries the symbols, so ``needed`` excludes every symbol under test. Under
    the single-sink design that made every abstention in the gate's own JSON
    artifact arrive with no recorded cause -- which is the whole reason 7 of 16
    abstentions could not be explained.
    """

    def test_records_a_refusal_the_warning_sink_suppresses(self) -> None:
        warnings: list[str] = []
        refusals: dict[str, str] = {}
        _RefusalReporter(warnings, {"init_mm"}, refusals).refuse(
            "modules", _REFUSAL,
        )
        assert warnings == [], "the production channel must stay filtered"
        assert refusals == {"modules": _REFUSAL}

    def test_records_a_refusal_with_no_warning_sink_at_all(self) -> None:
        """The two channels are independent, not one wrapped in the other."""
        refusals: dict[str, str] = {}
        _RefusalReporter(None, None, refusals).refuse("modules", _REFUSAL)
        assert refusals == {"modules": _REFUSAL}

    def test_records_the_refusals_the_warning_sink_also_reports(self) -> None:
        warnings: list[str] = []
        refusals: dict[str, str] = {}
        _RefusalReporter(warnings, {"modules"}, refusals).refuse(
            "modules", _REFUSAL,
        )
        assert warnings == [_REFUSAL]
        assert refusals == {"modules": _REFUSAL}

    def test_a_withdrawal_reaches_the_diagnostic_channel_too(self) -> None:
        """Both methods record; only the audience for the warning differs."""
        refusals: dict[str, str] = {}
        _RefusalReporter(None, {"other"}, refusals).withdraw("init_mm", _REFUSAL)
        assert refusals == {"init_mm": _REFUSAL}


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
        refusal_sink: dict[str, str] | None = None,
    ) -> list[str]:
        """Run the synthesis over a stub and return what reached the warning sink.

        *refusal_sink* is filled in place when given, so a caller can assert on
        both channels from one run rather than driving the stub twice.
        """
        dump, arch, init_task, btf_table = _synthetic_address_space()
        sink: list[str] = []
        synthesize_data_symbols(
            dump,
            arch,
            init_task,
            0,
            btf_table,
            warning_sink=sink,
            refusal_sink=refusal_sink,
            needed=needed,
            symbols=symbols,
        )
        return sink

    def test_no_symbol_table_means_no_fingerprinting(self) -> None:
        """The parameter is optional; omitting it skips the recovery and says so.

        The skip used to be silent, which reads exactly like a fingerprint that
        ran and found nothing -- and the two call for different responses, one
        from whoever built the call site and one from whoever owns the
        signatures. Roadmap R26.
        """
        refusals: dict[str, str] = {}
        self._synthesize(None, refusal_sink=refusals)
        for signature in TABLE_SIGNATURES:
            assert "was not attempted" in refusals[signature.symbol]
            assert "no symbol table was supplied" in refusals[signature.symbol]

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

    def test_an_unattempted_recovery_also_states_its_cause(self) -> None:
        """The branch that is never entered has to speak for itself.

        `net_namespace_list` is walked from `init_net`, so when `init_net` does
        not resolve -- as it cannot against an all-zero stub -- the walk never
        runs, and for as long as only the walk could refuse, the symbol went
        missing in silence. That was 7 of 20 dumps in the first instrumented
        corpus run, the largest unexplained group in it.
        """
        refusals: dict[str, str] = {}
        self._synthesize(
            {"init_task": 0xFFFF_FFFF_8100_0000}, refusal_sink=refusals,
        )
        assert "net_namespace_list" in refusals
        assert "init_net itself could not be recovered" in (
            refusals["net_namespace_list"]
        )

    def test_the_refusal_sink_still_hears_all_of_them(self) -> None:
        """The case above is exactly the one a reproduction gate produces.

        `needed` naming something else models a dump whose kallsyms already
        carries every fingerprinted symbol. The warning channel is right to stay
        quiet; the diagnostic channel going quiet with it is R24(b), and it is
        why the corpus gate could report an abstention but never its cause.
        """
        refusals: dict[str, str] = {}
        sink = self._synthesize(
            {"init_task": 0xFFFF_FFFF_8100_0000},
            needed={"init_files"},
            refusal_sink=refusals,
        )
        # `init_files` is the one name the caller asked about, so the backstop's
        # report of it is the only thing entitled to reach the warning channel.
        assert not any(s.symbol in w for s in TABLE_SIGNATURES for w in sink)
        for signature in TABLE_SIGNATURES:
            assert signature.symbol in refusals, signature.symbol
            assert "'_etext' is absent" in refusals[signature.symbol]


class TestRefusalTotality:
    """R26: every synthesizable symbol either appears or explains itself.

    The invariant the per-branch approach could not give. Each recovery here is
    `if <precondition>: produce ... else: (nothing)`, and only the ones that got
    as far as reading memory ever learned to refuse -- so a symbol could go
    missing in silence whenever BTF lacked a member or a pointer failed to
    translate. That is how `net_namespace_list` abstained on 7 of 20 corpus
    dumps with no recorded cause. Asserting the property, rather than adding an
    else-branch per precondition, is what stops the next omission being found
    the same way.
    """

    @staticmethod
    def _refusals(symbols: dict[str, int] | None) -> dict[str, str]:
        """Synthesize against a stub that can recover nothing, and collect why."""
        arch = X86_64Arch()
        delta = 0xFFFF_FFFF_8000_0000
        refusals: dict[str, str] = {}
        synthesize_data_symbols(
            _StubDump(data=b"\x00" * 0x2000),
            arch,
            InitTaskResult(va=delta + 0x1000, phys=0x1000, va_to_pa_delta=delta),
            0,
            _build_btf_table([]),
            refusal_sink=refusals,
            symbols=symbols,
        )
        return refusals

    def test_nothing_goes_missing_in_silence(self) -> None:
        """The whole point: no symbol is absent without a recorded reason."""
        refusals = self._refusals({"init_task": 0xFFFF_FFFF_8100_0000})
        assert refusals.keys() >= SYNTHESIZABLE_SYMBOLS

    def test_it_holds_without_a_symbol_table_too(self) -> None:
        """The other precondition shape, where the fingerprints never run."""
        refusals = self._refusals(None)
        assert refusals.keys() >= SYNTHESIZABLE_SYMBOLS

    def test_a_specific_reason_beats_the_backstop(self) -> None:
        """The backstop fills gaps; it must never overwrite a real explanation.

        `net_namespace_list` knows exactly why it declined here -- its anchor
        did not resolve -- and that wording is more useful than the generic one.
        """
        refusals = self._refusals({"init_task": 0xFFFF_FFFF_8100_0000})
        assert "init_net itself could not be recovered" in (
            refusals["net_namespace_list"]
        )
        assert "no step recorded why" not in refusals["net_namespace_list"]

    def test_the_backstop_names_itself_as_a_reporting_gap(self) -> None:
        """When it does fire, it must not read as a finding about the dump.

        A backstop message in the artifact is a defect report about
        `data_symbols`: some precondition declined without naming itself, and
        the fix is to make that branch speak.
        """
        refusals = self._refusals({"init_task": 0xFFFF_FFFF_8100_0000})
        generic = [n for n, r in refusals.items() if "no step recorded why" in r]
        assert generic, "this stub should still leave some gaps unattributed"
        for name in generic:
            assert "gap in this module's own reporting" in refusals[name]


class TestModuleKsetMaxSpanDerivation:
    """The window bound `synthesize_data_symbols` measures for `module_kset`.

    `recover_module_kset`'s `max_span` is `__bss_stop - init_task`, read out of
    the same de-shifted `symbols` dict the table fingerprints already depend
    on -- a tighter, dump-specific bound than the corpus-fitted `_SCAN_SPAN`,
    but only when both operands are present and ordered the way every real
    kernel's `.bss` is. Driven by patching `recover_module_kset` itself rather
    than by re-deriving the arithmetic separately: what is under test is
    whether the right value reaches the call, not whether subtraction works.
    """

    @staticmethod
    def _max_span(
        monkeypatch: pytest.MonkeyPatch, symbols: dict[str, int] | None,
    ) -> int | None:
        """Synthesize once and return the `max_span` `recover_module_kset` saw."""
        captured: dict[str, int | None] = {}

        def _spy(*_args: object, **kwargs: object) -> tuple[None, str]:
            captured["max_span"] = kwargs["max_span"]  # type: ignore[assignment]
            return None, "declined"

        monkeypatch.setattr("pakunoda.data_symbols.recover_module_kset", _spy)
        dump, arch, init_task, btf_table = _synthetic_address_space()
        synthesize_data_symbols(
            dump,
            arch,
            init_task,
            0,
            btf_table,
            symbols=symbols,
        )
        return captured["max_span"]

    def test_both_ends_present_and_ordered_yields_their_difference(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The ordinary case: `__bss_stop - init_task`, unchanged by KASLR.

        If the derivation were deleted and `max_span=None` were always passed
        instead, this would see `None` here rather than `0x8000` and fail.
        """
        symbols = {"init_task": 0x1000, "__bss_stop": 0x9000}
        assert self._max_span(monkeypatch, symbols) == 0x8000

    def test_no_symbol_table_means_no_measurement(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """`symbols` is optional; omitting it must skip the measurement, not raise."""
        assert self._max_span(monkeypatch, None) is None

    def test_missing_bss_stop_means_no_measurement(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Without `__bss_stop` the subtraction has only one operand.

        A derivation that dropped the presence check would call
        ``None - 0x1000`` and raise, rather than pass `None` through -- either
        way this fails if the guard is missing.
        """
        assert self._max_span(monkeypatch, {"init_task": 0x1000}) is None

    def test_missing_init_task_means_no_measurement(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The symmetric gap: `__bss_stop` alone is not a distance either."""
        assert self._max_span(monkeypatch, {"__bss_stop": 0x9000}) is None

    def test_bss_stop_at_or_below_init_task_means_no_measurement(
        self, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A non-positive span cannot bound a window above init_task.

        This is the call site's own `span > 0` guard, distinct from
        `_resolve_span`'s non-positive check on the callee side (see
        ``tests/unit/recovery/test_kobject.py::TestResolveSpan``) -- dropping
        this guard would forward `0` instead of `None`, which `_max_span`
        would see and this assertion would catch.
        """
        symbols = {"init_task": 0x9000, "__bss_stop": 0x9000}
        assert self._max_span(monkeypatch, symbols) is None
