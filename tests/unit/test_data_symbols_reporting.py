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

import struct
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest

from pakunoda.arch.x86_64 import X86_64Arch
from pakunoda.core.constants import PLUGIN_REQUIRED_SYMBOLS, VOL3_REQUIRED_SYMBOLS
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.core.vol3_contract import SYMBOL_REQUIREMENTS
from pakunoda.init_task import InitTaskResult
from pakunoda.recovery.fingerprints import (
    ARRAY_SIGNATURE_SYMBOLS,
    TABLE_SIGNATURES,
)
from pakunoda.recovery.hardware_anchors import HARDWARE_ANCHOR_SYMBOLS
from pakunoda.symbol_synthesis.entry import synthesize_data_symbols
from pakunoda.symbol_synthesis.init_mm import (
    INIT_MM_NOT_IDENTIFIED_WARNING,
    INIT_MM_WITHDRAWN_WARNING,
    SWAPPER_PG_DIR_DECLINED_WARNING,
)
from pakunoda.symbol_synthesis.init_mm_scan import (
    _INIT_MM_SCAN_RADIUS,
    INIT_MM_SCAN_NO_CANDIDATE_WARNING,
    INIT_MM_SCAN_NOT_CONFIRMED_WARNING,
    INIT_MM_SCAN_TRUNCATED_WARNING,
    INIT_MM_SCAN_UNREADABLE_WARNING,
    INIT_MM_UNCONFIRMED_WARNING,
    MmStructOffsets,
    _InitMmFrame,
    _scan_for_init_mm,
    _ScanSinks,
)
from pakunoda.symbol_synthesis.reporting import UNEXPLAINED_ABSENCE_WARNING, _RefusalReporter
from pakunoda.symbol_synthesis.symbol_sets import SYNTHESIZABLE_SYMBOLS

# The stub and BTF builder already exist for the pointer-following tests;
# reuse them rather than laying out a second synthetic address space.
from tests.unit.test_pipeline_pointer_following import (
    _MM_PGD_OFF,
    _TASK_ACTIVE_MM_OFF,
    _build_btf_table,
    _make_standard_btf_table,
    _StubDump,
)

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
        "signature",
        TABLE_SIGNATURES,
        ids=lambda s: s.symbol,
    )
    def test_every_table_signature_is_advertised(self, signature: object) -> None:
        """Adding a table entry cannot silently fail to reach the caller."""
        assert signature.symbol in SYNTHESIZABLE_SYMBOLS  # type: ignore[attr-defined]

    def test_covers_every_sockstat_symbol(self) -> None:
        """The three symbols Vol3 sockstat fetches unconditionally."""
        sockstat = {
            name for name, plugin in PLUGIN_REQUIRED_SYMBOLS.items() if plugin == "linux.sockstat"
        }
        assert not sockstat - SYNTHESIZABLE_SYMBOLS

    def test_advertises_nothing_volatility_does_not_want(self) -> None:
        """A name here that no Vol3 profile carries would make the synthesis run for it.

        Checked against `SYMBOL_REQUIREMENTS` rather than
        `VOL3_REQUIRED_SYMBOLS`, which is what it used to say. The two ask
        different questions and only the wider one is the right gate here:
        `VOL3_REQUIRED_SYMBOLS` is the *preflight* set, whose members are
        reported as missing on every dump that lacks them, while
        `SYMBOL_REQUIREMENTS` is every global Pakunoda knows how to type -- the
        names dwarf2json emits and a complete profile carries.

        The distinction became load-bearing when the namespace and credential
        family landed. `init_pid_ns` is in both, being a hard requirement of
        `linux.pidhashtable`; `init_nsproxy`, `init_fs`, `init_cred` and
        `init_user_ns` are typed by the contract and dereferenced by no plugin
        today, so promoting them into the preflight set to satisfy this
        assertion would have made four names report as missing on every dump in
        the corpus -- changing a published figure to keep a test literal.
        """
        assert not SYNTHESIZABLE_SYMBOLS - set(SYMBOL_REQUIREMENTS)

    def test_every_hard_plugin_requirement_here_is_also_preflighted(self) -> None:
        """The narrower relation the assertion above used to carry, kept explicit.

        Widening the gate must not quietly let a *required* name drift out of
        `VOL3_REQUIRED_SYMBOLS`, so the names that are in both stay pinned to
        both. `init_pid_ns` is the one this protects: it is synthesizable, and
        `linux.pidhashtable` will not run without it.
        """
        assert "init_pid_ns" in SYNTHESIZABLE_SYMBOLS
        assert "init_pid_ns" in VOL3_REQUIRED_SYMBOLS

    def test_the_set_is_exactly_these_twenty_seven(self) -> None:
        """The paper prints this number, and nothing else pins it.

        Every other assertion here is a set *relation*, so the cardinality is
        free to drift: it was eight at `d096a86` (2026-08-10), nine four days
        later when `module_kset` landed, fourteen once the namespace and
        credential family was wired -- `init_nsproxy`, `init_fs`, `init_cred`,
        `init_pid_ns` and `init_user_ns` -- seventeen with the three names
        below, and twenty-seven once the CONFIG_KALLSYMS_ALL=n statics were
        wired: `super_blocks` (ring walk from `init_fs`), `sysctl_table_root`
        (self-pointer scan), `log_buf`/`log_buf_len` (getter xrefs), the two
        mount hash tables (xref + cluster scan) and the four `*_seq_afinfo`
        (init_net's /proc/net walk, corroborated by code), and twenty-eight
        with R242's `mod_tree` (name-free, via the `__module_address` xref
        and the latch-tree climb from a loaded module; owner-approved
        2026-10-09 -- the name keeps "twenty_seven" only to stay stable, and
        the paper figure must change with it). One more
        `TableSignature` is all it takes to move it again, and that would
        silently falsify a published figure. Changing this test is
        therefore a deliberate act that comes with a paper edit.

        The three that took it from fourteen to seventeen are each a different
        kind of evidence, which is why they landed together:

        * ``idt_table`` comes from CPU-mandated geometry alone -- no symbol
          table, no BTF -- and is the only name here recoverable under
          ``CONFIG_KALLSYMS=n`` *and* ``CONFIG_DEBUG_INFO_BTF=n``. It is also
          the only one of the three in `VOL3_REQUIRED_SYMBOLS`.
        * ``iomem_resource`` is corroborated: a ``.data`` scan for the root of
          the I/O memory tree, checked against the symbol table's exported
          value.
        * ``sys_call_table`` comes from `ARRAY_SIGNATURE_SYMBOLS`, unioned in
          rather than listed, exactly as the `TABLE_SIGNATURES` half is.
        """
        assert {
            "idt_table",
            "init_cred",
            "init_files",
            "init_fs",
            "init_mm",
            "init_net",
            "init_nsproxy",
            "init_pid_ns",
            "init_user_ns",
            "iomem_resource",
            "log_buf",
            "log_buf_len",
            "mod_tree",  # R242 2026-10-09: the 28th, owner-approved
            "module_kset",
            "modules",
            "mount_hashtable",
            "mountpoint_hashtable",
            "net_namespace_list",
            "socket_file_ops",
            "sockfs_dentry_operations",
            "super_blocks",
            "swapper_pg_dir",
            "sys_call_table",
            "sysctl_table_root",
            "tcp4_seq_afinfo",
            "tcp6_seq_afinfo",
            "udp4_seq_afinfo",
            "udp6_seq_afinfo",
        } == SYNTHESIZABLE_SYMBOLS

    @pytest.mark.parametrize("symbol", sorted(ARRAY_SIGNATURE_SYMBOLS))
    def test_every_array_signature_is_advertised(self, symbol: str) -> None:
        """The array half is unioned in, so adding a row cannot miss the caller.

        The sibling of `test_every_table_signature_is_advertised`, and it pins
        the same defect one module over: `recover_array_symbols` shipped fully
        tested but unwired, so `sys_call_table` was recoverable and never
        recovered. Deriving the names rather than restating them is what makes
        a future ``ArraySignature`` reach `pipeline.py` on its own.
        """
        assert symbol in SYNTHESIZABLE_SYMBOLS

    @pytest.mark.parametrize("symbol", sorted(HARDWARE_ANCHOR_SYMBOLS))
    def test_every_hardware_anchor_table_is_advertised(self, symbol: str) -> None:
        """Same derivation rule for the tables that are themselves symbols.

        `HARDWARE_ANCHOR_SYMBOLS` comes from the strategy registry, so an
        architecture whose ``table_symbol`` is None -- aarch64's vector table --
        contributes nothing and needs no conditional here.
        """
        assert symbol in SYNTHESIZABLE_SYMBOLS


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

    def test_an_excuse_files_nothing_but_stops_the_backstop(self) -> None:
        sink: list[str] = []
        refusals: dict[str, str] = {}
        reporter = _RefusalReporter(sink, None, refusals)
        reporter.excuse("mod_tree")
        reporter.refuse_if_unexplained("mod_tree", _REFUSAL)
        assert (sink, refusals) == ([], {})

    def test_a_refusal_after_an_excuse_is_still_filed(self) -> None:
        sink: list[str] = []
        reporter = _RefusalReporter(sink, None)
        reporter.excuse("mod_tree")
        reporter.refuse("mod_tree", _REFUSAL)
        assert sink == [_REFUSAL]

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
            "modules",
            _REFUSAL,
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
            "modules",
            _REFUSAL,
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
            {"init_task": 0xFFFF_FFFF_8100_0000},
            needed={"init_files"},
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
            {"init_task": 0xFFFF_FFFF_8100_0000},
            refusal_sink=refusals,
        )
        assert "net_namespace_list" in refusals
        assert "init_net itself could not be recovered" in (refusals["net_namespace_list"])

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
        assert "init_net itself could not be recovered" in (refusals["net_namespace_list"])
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
        monkeypatch: pytest.MonkeyPatch,
        symbols: dict[str, int] | None,
    ) -> int | None:
        """Synthesize once and return the `max_span` `recover_module_kset` saw."""
        captured: dict[str, int | None] = {}

        def _spy(*_args: object, **kwargs: object) -> tuple[None, str]:
            captured["max_span"] = kwargs["max_span"]  # type: ignore[assignment]
            return None, "declined"

        monkeypatch.setattr("pakunoda.symbol_synthesis.modules.recover_module_kset", _spy)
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
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The ordinary case: `__bss_stop - init_task`, unchanged by KASLR.

        If the derivation were deleted and `max_span=None` were always passed
        instead, this would see `None` here rather than `0x8000` and fail.
        """
        symbols = {"init_task": 0x1000, "__bss_stop": 0x9000}
        assert self._max_span(monkeypatch, symbols) == 0x8000

    def test_no_symbol_table_means_no_measurement(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """`symbols` is optional; omitting it must skip the measurement, not raise."""
        assert self._max_span(monkeypatch, None) is None

    def test_missing_bss_stop_means_no_measurement(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Without `__bss_stop` the subtraction has only one operand.

        A derivation that dropped the presence check would call
        ``None - 0x1000`` and raise, rather than pass `None` through -- either
        way this fails if the guard is missing.
        """
        assert self._max_span(monkeypatch, {"init_task": 0x1000}) is None

    def test_missing_init_task_means_no_measurement(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """The symmetric gap: `__bss_stop` alone is not a distance either."""
        assert self._max_span(monkeypatch, {"__bss_stop": 0x9000}) is None

    def test_bss_stop_at_or_below_init_task_means_no_measurement(
        self,
        monkeypatch: pytest.MonkeyPatch,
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


class TestScanForInitMmRefusalSink:
    """R39: `_scan_for_init_mm` must say why it returned None, not just that it did.

    Four return-`None` paths, four distinct causes -- read directly off the
    function, which is what `TestSwapperPgDirAndInitMmDeclineWording` below
    relies on to turn a generic scan failure into the two specific refusals a
    caller actually needs.
    """

    ARCH = X86_64Arch()
    IMAGE_DELTA = 0xFFFF_FFFF_8000_0000
    PGD_OFF = _MM_PGD_OFF
    MM_COUNT_OFF = 80
    MM_USERS_OFF = 84
    #: 32 MiB in, so a buffer sized `INIT_TASK_PHYS + _INIT_MM_SCAN_RADIUS`
    #: plus headroom comfortably contains the window the scan reads.
    INIT_TASK_PHYS = 0x0200_0000

    def test_unreadable_window_appends_its_own_cause(self) -> None:
        """`dump.read` raising is a cause distinct from every other path."""
        dump = _StubDump(data=b"\x00" * 0x100)  # far smaller than the scan window
        sink: list[str] = []
        scan_radius = _INIT_MM_SCAN_RADIUS
        max_field = self.PGD_OFF + self.ARCH.pointer_size
        scan_start = max(0, self.INIT_TASK_PHYS - scan_radius)
        need = 2 * scan_radius + max_field

        found = _scan_for_init_mm(
            dump,
            self.ARCH,
            self.INIT_TASK_PHYS,
            MmStructOffsets(self.PGD_OFF),
            frame=_InitMmFrame(image_delta=self.IMAGE_DELTA),
            sinks=_ScanSinks(refusals=sink),
        )

        assert found is None
        assert sink == [INIT_MM_SCAN_UNREADABLE_WARNING.format(need, scan_start)]

    def test_truncated_window_appends_its_own_cause(self) -> None:
        """A short read (never raises, just too little data) is a distinct cause.

        Production `MemoryDump.read` always raises rather than truncating (see
        `core/memory_dump.py`), so this exercises the defensive branch with a
        stub built specifically to truncate instead of raising.
        """

        class _TruncatingDump:
            """Always returns fewer bytes than asked, without raising."""

            def read(self, phys_offset: int, size: int) -> bytes:
                return b"\x00" * min(size, 10)

        sink: list[str] = []
        max_field = self.PGD_OFF + self.ARCH.pointer_size

        found = _scan_for_init_mm(
            _TruncatingDump(),  # type: ignore[arg-type]
            self.ARCH,
            self.INIT_TASK_PHYS,
            MmStructOffsets(self.PGD_OFF),
            frame=_InitMmFrame(image_delta=self.IMAGE_DELTA),
            sinks=_ScanSinks(refusals=sink),
        )

        assert found is None
        assert sink == [INIT_MM_SCAN_TRUNCATED_WARNING.format(10, max_field)]

    def test_not_confirmed_appends_its_own_cause(self) -> None:
        """A candidate exists, but does not carry the expected pgd."""
        size = self.INIT_TASK_PHYS + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(size)
        decoy_phys = self.INIT_TASK_PHYS + 0x1_0000
        decoy_pgd = 0xFFFF_FFFF_8100_0000
        expected_pgd_va = 0xFFFF_FFFF_8200_0000  # matches nothing in the window
        struct.pack_into("<Q", buf, decoy_phys + self.PGD_OFF, decoy_pgd)
        struct.pack_into("<i", buf, decoy_phys + self.MM_COUNT_OFF, 1)
        struct.pack_into("<i", buf, decoy_phys + self.MM_USERS_OFF, 2)
        dump = _StubDump(data=bytes(buf))
        sink: list[str] = []

        found = _scan_for_init_mm(
            dump,
            self.ARCH,
            self.INIT_TASK_PHYS,
            MmStructOffsets(self.PGD_OFF, mm_count=self.MM_COUNT_OFF, mm_users=self.MM_USERS_OFF),
            frame=_InitMmFrame(image_delta=self.IMAGE_DELTA, expected_pgd_va=expected_pgd_va),
            sinks=_ScanSinks(refusals=sink),
        )

        assert found is None
        assert sink == [
            INIT_MM_SCAN_NOT_CONFIRMED_WARNING.format(0, 1, expected_pgd_va),
        ]

    def test_no_candidate_appends_its_own_cause(self) -> None:
        """No slot in the window passes the structural filters at all."""
        size = self.INIT_TASK_PHYS + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        dump = _StubDump(data=b"\x00" * size)  # no mm_struct anywhere in the window
        sink: list[str] = []
        scan_size = 2 * _INIT_MM_SCAN_RADIUS

        found = _scan_for_init_mm(
            dump,
            self.ARCH,
            self.INIT_TASK_PHYS,
            MmStructOffsets(self.PGD_OFF, mm_count=self.MM_COUNT_OFF, mm_users=self.MM_USERS_OFF),
            frame=_InitMmFrame(image_delta=self.IMAGE_DELTA),
            sinks=_ScanSinks(refusals=sink),
        )

        assert found is None
        assert sink == [INIT_MM_SCAN_NO_CANDIDATE_WARNING.format(scan_size)]

    def test_refusal_sink_is_optional(self) -> None:
        """Every path above must keep working with the default, sink-less `sinks`."""
        dump = _StubDump(data=b"\x00" * 0x100)

        found = _scan_for_init_mm(
            dump,
            self.ARCH,
            self.INIT_TASK_PHYS,
            MmStructOffsets(self.PGD_OFF),
            frame=_InitMmFrame(image_delta=self.IMAGE_DELTA),
        )  # must not raise for lack of a sink

        assert found is None


class TestSwapperPgDirAndInitMmDeclineWording:
    """R39: the specific cause from `_scan_for_init_mm` must reach both symbols.

    `swapper_pg_dir` is derived from `init_mm.pgd`, so when the .data scan
    cannot identify `init_mm`, neither symbol used to have a reason of its
    own -- both fell through to the generic backstop
    (`UNEXPLAINED_ABSENCE_WARNING`), which says nothing about why, on 8 of the
    corpus's x86_64 dumps.
    """

    ARCH = X86_64Arch()
    DELTA = 0xFFFF_FFFF_8000_0000
    INIT_TASK_PHYS = 0x0200_0000
    #: What vmcoreinfo claims `swapper_pg_dir` is -- nothing in the window
    #: below carries it, which is what makes the scan decline as "not
    #: confirmed" rather than "no candidate".
    PUBLISHED_PGD = 0xFFFF_FFFF_8200_0000
    #: Page-aligned, kernel-image, passes every structural filter -- but the
    #: wrong value, so it cannot confirm the expected pgd above.
    DECOY_PGD = 0xFFFF_FFFF_8100_0000

    def _synthesize(self) -> tuple[dict[str, int], dict[str, str]]:
        """Run the synthesis with active_mm/mm both NULL and a decoy in the window.

        Neither `mm` nor `active_mm` resolves, so `synthesized` never gets a
        borrowed `init_mm` to withdraw -- this is the "nothing to withdraw"
        shape, covered separately from
        `TestWithdrawalSurvivesAlongsideTheNewDecline` below.
        """
        size = self.INIT_TASK_PHYS + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(size)
        decoy_phys = self.INIT_TASK_PHYS + 0x1_0000
        struct.pack_into("<Q", buf, decoy_phys + _MM_PGD_OFF, self.DECOY_PGD)
        dump = _StubDump(data=bytes(buf))
        init_result = InitTaskResult(
            va=self.INIT_TASK_PHYS + self.DELTA,
            phys=self.INIT_TASK_PHYS,
            va_to_pa_delta=self.DELTA,
        )
        vmcoreinfo = VMCoreinfoFacts(
            osrelease="6.1.0-test",
            kernel_offset=0,
            symbols={"swapper_pg_dir": self.PUBLISHED_PGD},
            numbers={},
            page_size=None,
            cross_validated=True,
            compared_symbols=1,
        )
        refusals: dict[str, str] = {}
        syms = synthesize_data_symbols(
            dump,
            self.ARCH,
            init_result,
            0,
            _make_standard_btf_table(),
            vmcoreinfo=vmcoreinfo,
            refusal_sink=refusals,
        )
        return syms, refusals

    def _expected_scan_cause(self) -> str:
        """The exact cause `_scan_for_init_mm` must hand up: 0 of 1 confirm."""
        return INIT_MM_SCAN_NOT_CONFIRMED_WARNING.format(0, 1, self.PUBLISHED_PGD)

    def test_swapper_pg_dir_gets_the_specific_decline_not_the_backstop(self) -> None:
        _, refusals = self._synthesize()

        assert refusals["swapper_pg_dir"] == SWAPPER_PG_DIR_DECLINED_WARNING.format(
            self._expected_scan_cause(),
        )
        # The one thing this text must never say -- see R39's brief on why.
        assert "not that swapper_pg_dir is absent from the profile" in (refusals["swapper_pg_dir"])
        assert refusals["swapper_pg_dir"] != UNEXPLAINED_ABSENCE_WARNING.format(
            "swapper_pg_dir",
        )

    def test_init_mm_gets_the_specific_decline_with_nothing_to_withdraw(self) -> None:
        _, refusals = self._synthesize()

        assert refusals["init_mm"] == INIT_MM_NOT_IDENTIFIED_WARNING.format(
            self._expected_scan_cause(),
        )
        assert "was withdrawn" not in refusals["init_mm"]  # this is the no-borrow branch
        assert refusals["init_mm"] != UNEXPLAINED_ABSENCE_WARNING.format("init_mm")

    def test_r40_stays_closed_even_though_vmcoreinfo_published_a_value(self) -> None:
        """Withholding the *value* is by design; R39 only threads out the cause.

        `expected_pgd_va` is available here -- vmcoreinfo published it -- and
        the guard is that it must never be written into `synthesized` on this
        path regardless.
        """
        syms, _ = self._synthesize()
        assert "swapper_pg_dir" not in syms


class TestWithdrawalSurvivesAlongsideTheNewDecline:
    """The withdrawal path is semantically distinct and must keep its own wording.

    Unlike `TestSwapperPgDirAndInitMmDeclineWording`, `active_mm` here resolves
    to a real (if unreachable) kernel pointer, so `synthesized["init_mm"]`
    holds a borrowed value the scan below must retract rather than merely
    decline.
    """

    def test_withdrawal_text_is_not_replaced_by_the_new_decline_text(self) -> None:
        arch = X86_64Arch()
        delta = 0xFFFF_FFFF_8000_0000
        init_task_phys = 0x0200_0000
        # A kernel VA that is neither image nor linear-map range, so it is
        # classified VMALLOC by elimination and `_va_to_phys` declines to
        # translate it -- `active_mm` is borrowed into `synthesized["init_mm"]`
        # at the read itself, before any translation is attempted.
        active_mm_va = 0xFFFF_D000_0000_0000

        size = init_task_phys + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(size)
        struct.pack_into("<Q", buf, init_task_phys + _TASK_ACTIVE_MM_OFF, active_mm_va)
        # Deliberately nothing else in the window: the .data scan must find no
        # candidate at all, forcing `_scan_for_init_mm`'s "no candidate" path.
        dump = _StubDump(data=bytes(buf))
        init_result = InitTaskResult(
            va=init_task_phys + delta,
            phys=init_task_phys,
            va_to_pa_delta=delta,
        )

        refusals: dict[str, str] = {}
        syms = synthesize_data_symbols(
            dump,
            arch,
            init_result,
            0,
            _make_standard_btf_table(),
            refusal_sink=refusals,
        )

        scan_size = 2 * _INIT_MM_SCAN_RADIUS
        scan_cause = INIT_MM_SCAN_NO_CANDIDATE_WARNING.format(scan_size)

        assert "init_mm" not in syms
        assert "swapper_pg_dir" not in syms
        assert refusals["init_mm"] == INIT_MM_WITHDRAWN_WARNING.format(active_mm_va)
        assert refusals["swapper_pg_dir"] == SWAPPER_PG_DIR_DECLINED_WARNING.format(
            scan_cause,
        )


class TestUnconfirmedCandidateIsNotPublished:
    """The `.data` scan found a candidate and nothing could confirm it.

    With no vmcoreinfo `swapper_pg_dir` there is no discriminator, so the scan
    can only rank candidates by distance from `init_task`. The window's filter
    admits 1132 slots on `debian-12_6.1.0-28-arm64`, so nearest-of-many is a
    tie-break and not an identification, and neither symbol may be published.

    The candidate is still returned, because the page-table walker can test it
    in a way this function cannot; what must not happen is a symbol appearing.
    """

    ARCH = X86_64Arch()
    DELTA = 0xFFFF_FFFF_8000_0000
    INIT_TASK_PHYS = 0x0200_0000
    #: The nearer of two rivals, so it is the one nearest-wins would pick.
    DECOY_OFFSET = 0x1_0000
    #: A second, further slot that passes the same filters. Two is the whole
    #: point: with one candidate the window identifies it by elimination, and
    #: the recovery is entitled to publish. Nearest-of-two is a tie-break.
    RIVAL_OFFSET = 0x30_0000
    #: Page-aligned and kernel-image, so both pass every structural filter.
    #: Nothing here says either is the *right* mm_struct, which is the point.
    DECOY_PGD = 0xFFFF_FFFF_8100_0000
    RIVAL_PGD = 0xFFFF_FFFF_8180_0000

    def _synthesize(self) -> tuple[dict[str, int], dict[str, str]]:
        """No vmcoreinfo at all, so `expected_pgd_va` is None."""
        size = self.INIT_TASK_PHYS + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(size)
        decoy_phys = self.INIT_TASK_PHYS + self.DECOY_OFFSET
        struct.pack_into("<Q", buf, decoy_phys + _MM_PGD_OFF, self.DECOY_PGD)
        rival_phys = self.INIT_TASK_PHYS + self.RIVAL_OFFSET
        struct.pack_into("<Q", buf, rival_phys + _MM_PGD_OFF, self.RIVAL_PGD)
        dump = _StubDump(data=bytes(buf))
        init_result = InitTaskResult(
            va=self.INIT_TASK_PHYS + self.DELTA,
            phys=self.INIT_TASK_PHYS,
            va_to_pa_delta=self.DELTA,
        )
        refusals: dict[str, str] = {}
        syms = synthesize_data_symbols(
            dump,
            self.ARCH,
            init_result,
            0,
            _make_standard_btf_table(),
            refusal_sink=refusals,
        )
        return syms, refusals

    def _expected_cause(self) -> str:
        mm_va = self.INIT_TASK_PHYS + self.DECOY_OFFSET + self.DELTA
        return INIT_MM_UNCONFIRMED_WARNING.format(
            2,
            mm_va,
            self.DECOY_PGD,
            self.DECOY_OFFSET,
        )

    def test_neither_symbol_is_published(self) -> None:
        """The regression this class exists for."""
        syms, _ = self._synthesize()

        assert "init_mm" not in syms
        assert "swapper_pg_dir" not in syms

    def test_init_mm_says_why_rather_than_falling_to_the_backstop(self) -> None:
        _, refusals = self._synthesize()

        assert refusals["init_mm"] == INIT_MM_NOT_IDENTIFIED_WARNING.format(
            self._expected_cause(),
        )
        assert refusals["init_mm"] != UNEXPLAINED_ABSENCE_WARNING.format("init_mm")

    def test_swapper_pg_dir_inherits_the_same_cause(self) -> None:
        _, refusals = self._synthesize()

        assert refusals["swapper_pg_dir"] == SWAPPER_PG_DIR_DECLINED_WARNING.format(
            self._expected_cause(),
        )
        # The narrow wording R39 exists to protect, on this branch too.
        assert "not that swapper_pg_dir is absent from the profile" in (refusals["swapper_pg_dir"])

    def test_the_cause_names_proximity_as_the_thing_that_is_not_evidence(self) -> None:
        """A reader of `symbol_refusals` must be able to tell this apart.

        "0 of 1 candidates carry pgd X" (an oracle existed and nothing matched)
        and "nothing could confirm it" are different failures with different
        fixes, so they must not render alike.
        """
        _, refusals = self._synthesize()

        assert "distance does not identify a static symbol" in refusals["init_mm"]


class TestConfirmedCandidateIsPublished:
    """The other arm of the gate: an oracle match does publish.

    Guarded because the gate has two arms and the suite only ever exercised
    one. `test_arm64_active_mm_is_user_mm_fallback_scan` used to reach this
    arm; when it was retargeted to assert the abstention, nothing replaced it,
    and `synthesize_data_symbols` could have stopped publishing `init_mm`
    altogether without a single test noticing.
    """

    ARCH = X86_64Arch()
    DELTA = 0xFFFF_FFFF_8000_0000
    INIT_TASK_PHYS = 0x0200_0000
    REAL_OFFSET = 0x30_0000
    DECOY_OFFSET = 0x1_0000
    #: What vmcoreinfo publishes, and what exactly one planted candidate
    #: carries -- the confirmation the unconfirmed case lacks.
    REAL_PGD = 0xFFFF_FFFF_8200_0000
    DECOY_PGD = 0xFFFF_FFFF_8100_0000

    def _synthesize(self) -> tuple[dict[str, int], dict[str, str]]:
        size = self.INIT_TASK_PHYS + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(size)
        # The decoy is nearer, so distance alone would pick the wrong one.
        # Only the oracle separates them, which is the point.
        struct.pack_into(
            "<Q",
            buf,
            self.INIT_TASK_PHYS + self.DECOY_OFFSET + _MM_PGD_OFF,
            self.DECOY_PGD,
        )
        struct.pack_into(
            "<Q",
            buf,
            self.INIT_TASK_PHYS + self.REAL_OFFSET + _MM_PGD_OFF,
            self.REAL_PGD,
        )
        dump = _StubDump(data=bytes(buf))
        init_result = InitTaskResult(
            va=self.INIT_TASK_PHYS + self.DELTA,
            phys=self.INIT_TASK_PHYS,
            va_to_pa_delta=self.DELTA,
        )
        vmcoreinfo = VMCoreinfoFacts(
            osrelease="6.1.0-test",
            kernel_offset=0,
            symbols={"swapper_pg_dir": self.REAL_PGD},
            numbers={},
            page_size=None,
            cross_validated=True,
            compared_symbols=1,
        )
        refusals: dict[str, str] = {}
        syms = synthesize_data_symbols(
            dump,
            self.ARCH,
            init_result,
            0,
            _make_standard_btf_table(),
            vmcoreinfo=vmcoreinfo,
            refusal_sink=refusals,
        )
        return syms, refusals

    def test_the_confirmed_candidate_is_published_not_the_nearest(self) -> None:
        syms, _ = self._synthesize()

        assert syms["init_mm"] == self.INIT_TASK_PHYS + self.REAL_OFFSET + self.DELTA
        assert syms["swapper_pg_dir"] == self.REAL_PGD

    def test_neither_symbol_is_refused_when_one_was_confirmed(self) -> None:
        _, refusals = self._synthesize()

        assert "init_mm" not in refusals
        assert "swapper_pg_dir" not in refusals


class TestUnconfirmedCandidateStillReachesTheWalker:
    """The half of the fix that preserves capability, rather than removing it.

    Withholding the symbol is only half the change; the pgd must still be
    offered to `_build_verified_walker`, which can test it in a way this
    function cannot. Line coverage cannot see this -- both lines execute
    either way -- so it is asserted on the call instead: deleting either the
    hint assignment or the anchor append leaves every other test green.
    """

    def test_the_unconfirmed_pgd_is_offered_as_a_hinted_anchor(self) -> None:
        cls = TestUnconfirmedCandidateIsNotPublished
        size = cls.INIT_TASK_PHYS + _INIT_MM_SCAN_RADIUS + 1024 * 1024
        buf = bytearray(size)
        struct.pack_into(
            "<Q",
            buf,
            cls.INIT_TASK_PHYS + cls.DECOY_OFFSET + _MM_PGD_OFF,
            cls.DECOY_PGD,
        )
        struct.pack_into(
            "<Q",
            buf,
            cls.INIT_TASK_PHYS + cls.RIVAL_OFFSET + _MM_PGD_OFF,
            cls.RIVAL_PGD,
        )
        dump = _StubDump(data=bytes(buf))
        init_result = InitTaskResult(
            va=cls.INIT_TASK_PHYS + cls.DELTA,
            phys=cls.INIT_TASK_PHYS,
            va_to_pa_delta=cls.DELTA,
        )

        with patch(
            "pakunoda.symbol_synthesis.translation._build_verified_walker",
            return_value=None,
        ) as build:
            synthesize_data_symbols(
                dump,
                cls.ARCH,
                init_result,
                0,
                _make_standard_btf_table(),
            )

        assert build.call_args.kwargs["fallback_anchors"] == [
            ("unconfirmed init_mm.pgd", cls.DECOY_PGD),
        ]


class TestSpecificRefusalSurvivesBackstop:
    """R26's backstop must defer to a refusal `_scan_for_init_mm` already filed.

    Exercises `_RefusalReporter.refuse_if_unexplained` directly -- the
    mechanism this module's own docstring says a specific reason always beats
    -- with the R39 wording rather than a placeholder, so a regression that
    made the two drift could not slip through unnoticed.
    """

    def test_refuse_if_unexplained_does_not_overwrite_a_specific_refusal(self) -> None:
        refusals: dict[str, str] = {}
        reporter = _RefusalReporter(None, None, refusals)
        specific = SWAPPER_PG_DIR_DECLINED_WARNING.format("the window was empty")

        reporter.refuse("swapper_pg_dir", specific)
        reporter.refuse_if_unexplained(
            "swapper_pg_dir",
            UNEXPLAINED_ABSENCE_WARNING.format("swapper_pg_dir"),
        )

        assert refusals["swapper_pg_dir"] == specific
        assert "no step recorded why" not in refusals["swapper_pg_dir"]


class TestVaBitsConflictReachesTheSink:
    """A width the note and the link base disagree about must not stay private.

    `VirtualTranslator.for_dump` prefers vmcoreinfo, which is right -- it is the
    kernel's own statement, while the inferred width is a deduction from which
    link base explains `_text`. But preferring one reading does not make the
    other go away: one of the two is wrong, and which one changes the level
    count and the whole linear map. The synthesis is where the translator is
    built, so it is where the disagreement has to be said out loud.

    The fixture is the shared x86_64 synthetic image, and its LA57 flag is the
    cheapest published width available here. What is under test is the wiring,
    not the widths: production x86_64 infers no width at all, because
    `X86_64Arch` declares one link base and therefore reports
    `KimageReading.va_bits is None`.
    """

    @staticmethod
    def _synthesize(published_la57: int, inferred: int | None) -> list[str]:
        dump, arch, init_task, btf_table = _synthetic_address_space()
        sink: list[str] = []
        synthesize_data_symbols(
            dump,
            arch,
            init_task,
            0,
            btf_table,
            warning_sink=sink,
            vmcoreinfo=VMCoreinfoFacts(
                osrelease="6.1.0-test",
                kernel_offset=0,
                symbols={},
                numbers={"pgtable_l5_enabled": published_la57},
                page_size=None,
                cross_validated=True,
                compared_symbols=1,
            ),
            inferred_va_bits=inferred,
        )
        return sink

    def test_a_disagreement_is_reported(self) -> None:
        warnings = self._synthesize(published_la57=0, inferred=57)
        conflicts = [w for w in warnings if "VA_BITS conflict" in w]
        assert len(conflicts) == 1
        assert "48" in conflicts[0] and "57" in conflicts[0]

    def test_agreement_says_nothing(self) -> None:
        assert not [
            w for w in self._synthesize(published_la57=0, inferred=48) if "VA_BITS conflict" in w
        ]

    def test_no_inference_says_nothing(self) -> None:
        """The x86_64 production case: nothing infers a width, so nothing conflicts."""
        assert not [
            w for w in self._synthesize(published_la57=1, inferred=None) if "VA_BITS conflict" in w
        ]
