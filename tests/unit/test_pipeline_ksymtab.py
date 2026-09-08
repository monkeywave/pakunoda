"""Pipeline wiring for the ``__ksymtab`` carve (Ladder B rung 3).

`carve_ksymtab` and `recover_modules_symbol` were in the tree and tested but
nothing in the pipeline called them. These tests pin the four decisions the
wiring makes: when the carve is worth its full-dump cost, what it is allowed to
fill, what survives a carve that finds nothing, and when the module-list
recovery rides along -- only when the carve self-derived an image delta, its
outcome recorded whether the head was adopted or refused.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

from pakunoda.arch.registry import X86_64
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import KSYMTAB_SUPPLIABLE, VOL3_REQUIRED_SYMBOLS
from pakunoda.core.deshift import KALLSYMS_VA_BITS_KEY
from pakunoda.generators.isf_validator import ValidationResult
from pakunoda.pipeline import (
    KSYMTAB_ADOPTED_KEY,
    KSYMTAB_PROVENANCE,
    MODULE_LIST_PROVENANCE,
    MODULES_SYMBOL_KEY,
    Pipeline,
    PipelineResult,
    _ksymtab_va_pa_delta,
    _physical_pointer_reader,
)
from pakunoda.recovery.ksymtab import (
    KSYMTAB_NO_TABLE_WARNING,
    LAYOUT_ABS64,
    LAYOUT_PREL32_V3,
    KsymtabFacts,
)
from pakunoda.recovery.module_list import MODULE_LIST_NO_TRANSLATION_WARNING
from tests.conftest import (
    banner_result,
    btf_result,
    kallsyms_result,
    mock_dump_context,
    mock_type_store,
    mock_type_table,
)

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    import pytest

_ARCH = X86_64
_CONFIG = PakunodaConfig()
_DELTA = 0xFFFF_FFFF_8000_0000


def _facts(
    *,
    symbols: Mapping[str, int],
    entry_count: int,
    layout: str = LAYOUT_ABS64,
    va_pa_delta: int | None = _DELTA,
) -> KsymtabFacts:
    """A synthetic `KsymtabFacts` carrying just the fields the wiring reads."""
    return KsymtabFacts(
        symbols=symbols,
        entry_count=entry_count,
        layout=layout,
        strings_start=0x1000,
        strings_end=0x1800,
        table_start=0x4000,
        va_pa_delta=va_pa_delta,
    )


def _merge(
    monkeypatch: pytest.MonkeyPatch,
    symbols: dict[str, int],
    *,
    missing: list[str],
    carve: Any,
    recover: Any = None,
    kaslr_shift: int = 0,
    kernel_version: str = "4.9.0",
    va_bits: int | None = None,
    require_suppliable: bool = False,
    scan_results: Sequence[Any] = (),
    banner_bytes: bytes | None = None,
) -> PipelineResult:
    """Drive `_merge_ksymtab` with the two recoveries and the cost gate patched.

    *missing* is what the (locally imported) cost gate reports, *carve* stands in
    for `carve_ksymtab`, and *recover* (when given) for `recover_modules_symbol`;
    a recovery left None raises if the wiring reaches it, which is what several
    cases assert against. *kaslr_shift* is the slide the wiring de-shifts carved
    runtime VAs by; it defaults to 0, the identity, for the cases that do not
    care about the frame. *kernel_version* is the release the result carries,
    which the wiring forwards to the carve as ``version_hint``; the cost gate
    is patched out, so it reaches nothing else here. *require_suppliable*
    selects the narrowed BTF-branch gate, and defaults to False -- the no-BTF
    branch's value -- so every case written before it keeps its behaviour.
    *scan_results* and *banner_bytes* are what `_banner_phys` reads to resolve
    the banner window the carve searches first; both default to "no banner
    was found", which is the state every case written before them assumed.
    """
    monkeypatch.setattr(
        "pakunoda.core.constants.unsatisfied_required_symbols",
        lambda *a, **k: missing,
    )
    monkeypatch.setattr("pakunoda.pipeline.carve_ksymtab", carve)

    def _forbidden(*a: Any, **k: Any) -> Any:
        raise AssertionError("recover_modules_symbol must not be called")

    monkeypatch.setattr(
        "pakunoda.pipeline.recover_modules_symbol", recover or _forbidden
    )
    result = PipelineResult(kernel_version=kernel_version)
    result.scan_results = list(scan_results)
    result.banner_bytes = banner_bytes
    if va_bits is not None:
        result.metadata[KALLSYMS_VA_BITS_KEY] = va_bits
    Pipeline._merge_ksymtab(
        result, MagicMock(name="dump"), _ARCH, _CONFIG, symbols, kaslr_shift,
        require_suppliable=require_suppliable,
    )
    return result


class TestCostGate:
    """A satisfied required-symbol set skips the full-dump carve entirely."""

    def test_no_missing_symbols_never_carves(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _boom(*a: Any, **k: Any) -> Any:
            raise AssertionError("carve_ksymtab must not be called")

        result = _merge(monkeypatch, {"init_task": 1}, missing=[], carve=_boom)

        assert result.ksymtab is None
        assert KSYMTAB_ADOPTED_KEY not in result.metadata
        assert "ksymtab" not in result.timings


class TestHappyAdopt:
    """A resolved table fills gaps only and records what it contributed."""

    def test_gaps_filled_existing_untouched(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        symbols = {"init_task": 0xDEAD}
        # va_pa_delta=None keeps the module-list ride-along out of this case,
        # which isolates the ksymtab adoption; the ride-along has its own class.
        facts = _facts(
            symbols={"init_task": 0xBEEF, "printk": 0x1234},
            entry_count=2,
            va_pa_delta=None,
        )
        result = _merge(
            monkeypatch, symbols, missing=["printk"], carve=lambda *a, **k: (facts, None)
        )

        assert symbols["init_task"] == 0xDEAD  # gap-fill never overrides
        assert symbols["printk"] == 0x1234
        assert result.ksymtab is facts
        record = result.metadata[KSYMTAB_ADOPTED_KEY]
        assert record["provenance"] == KSYMTAB_PROVENANCE
        assert record["layout"] == LAYOUT_ABS64
        assert record["entry_count"] == 2
        assert record["symbols"] == ["printk"]
        assert "ksymtab" in result.timings


class TestDecline:
    """A carve that finds no table records a warning and adopts nothing."""

    def test_declined_carve(self, monkeypatch: pytest.MonkeyPatch) -> None:
        symbols = {"init_task": 0xDEAD}
        reason = KSYMTAB_NO_TABLE_WARNING.format(4)
        result = _merge(
            monkeypatch, symbols, missing=["printk"],
            carve=lambda *a, **k: (None, reason),
        )

        assert result.ksymtab is None
        assert KSYMTAB_ADOPTED_KEY not in result.metadata
        assert symbols == {"init_task": 0xDEAD}
        assert any(reason in w for w in result.warnings)


class TestHybridPrel32NoDelta:
    """A located-but-unnamed PREL32 table is recorded, and modules is not tried."""

    def test_records_extent_without_symbols(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facts = _facts(
            symbols={}, entry_count=10, layout=LAYOUT_PREL32_V3, va_pa_delta=None
        )
        # recover left None: the default forbidden stub asserts it is not reached.
        result = _merge(
            monkeypatch, {"init_task": 1}, missing=["printk"],
            carve=lambda *a, **k: (facts, "no delta"),
        )

        assert result.ksymtab is facts
        record = result.metadata[KSYMTAB_ADOPTED_KEY]
        assert record["symbols"] == []
        assert record["entry_count"] == 10
        assert record["layout"] == LAYOUT_PREL32_V3
        assert MODULES_SYMBOL_KEY not in result.metadata


class TestModulesRideAlong:
    """The module-list recovery runs only with a delta, recording either outcome."""

    @staticmethod
    def _ride_along(
        monkeypatch: pytest.MonkeyPatch, *, va_bits: int | None = None
    ) -> dict[str, Any]:
        """Drive the ride-along with a recording stub, and return what it saw.

        Mirrors `TestVersionHintPlumbing._capturing_carve` below rather than
        hand-rolling the same closure twice: the two width cases differ only in
        whether a width was published, and spelling the rest out at each of them
        put the carve stub's own signature in two places.
        """
        seen: dict[str, Any] = {}

        def _recover(*a: Any, **k: Any) -> Any:
            seen.update(k)
            return 0xCAFE, MODULE_LIST_PROVENANCE

        _merge(
            monkeypatch, {"init_task": 1}, missing=["modules"],
            carve=lambda *a, **k: (_facts(symbols={"printk": 0x1}, entry_count=1), None),
            recover=_recover, va_bits=va_bits,
        )
        return seen

    def test_modules_adopted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        facts = _facts(symbols={"printk": 0x1}, entry_count=1)
        symbols = {"init_task": 1}
        result = _merge(
            monkeypatch, symbols, missing=["modules"],
            carve=lambda *a, **k: (facts, None),
            recover=lambda *a, **k: (0xCAFE, MODULE_LIST_PROVENANCE),
        )

        assert symbols["modules"] == 0xCAFE
        assert result.metadata[MODULES_SYMBOL_KEY] == {
            "address": 0xCAFE,
            "provenance": MODULE_LIST_PROVENANCE,
        }
        # The module recovery riding along does not disturb the ksymtab record.
        assert result.ksymtab is facts
        assert result.metadata[KSYMTAB_ADOPTED_KEY]["symbols"] == ["printk"]

    def test_modules_refused_does_not_break_ksymtab(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facts = _facts(symbols={"printk": 0x1}, entry_count=1)
        symbols = {"init_task": 1}
        reason = MODULE_LIST_NO_TRANSLATION_WARNING.format(7)
        result = _merge(
            monkeypatch, symbols, missing=["modules"],
            carve=lambda *a, **k: (facts, None),
            recover=lambda *a, **k: (None, reason),
        )

        assert "modules" not in symbols
        assert result.metadata[MODULES_SYMBOL_KEY] == {"refused": reason}
        assert result.ksymtab is facts
        assert result.metadata[KSYMTAB_ADOPTED_KEY]["symbols"] == ["printk"]

    def test_the_inferred_address_width_reaches_the_recovery(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`_attempt_modules_symbol` passes the published width, not only the release.

        The ride-along nominates the ``modules`` head by asking whether a
        candidate VA lies in the kernel-image window, so it is as width-keyed
        as the carve that reaches it. It runs downstream of `_merge_ksymtab`,
        which is itself downstream of the de-shift that published the width,
        so `result.metadata` already holds it.
        """
        seen = self._ride_along(monkeypatch, va_bits=39)

        assert seen["va_bits"] == 39
        assert seen["version_hint"] == "4.9.0"

    def test_an_unpublished_width_reaches_the_recovery_as_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No published width leaves the recovery on the architecture default."""
        seen = self._ride_along(monkeypatch)

        assert seen["va_bits"] is None


class TestDeshiftIntoLinkFrame:
    """Carved runtime VAs are de-shifted before joining the link-frame table.

    `carve_ksymtab` names abs64 exports from the KASLR-slid absolute pointers in
    the table, and `recover_modules_symbol` returns a runtime VA, while *symbols*
    is kept in the de-shifted link frame kallsyms feeds. The wiring must reconcile
    the two frames by de-shifting once, or the emitted profile mixes them and
    Volatility walks addresses that are off by the slide.
    """

    _SHIFT = 0x1000_0000
    _RUNTIME_VA = 0xFFFF_FFFF_8123_4000  # a kernel-image VA the slide actually moves

    def test_ksymtab_symbols_are_deshifted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        expected = _ARCH.deshift_va(self._RUNTIME_VA, self._SHIFT)
        assert expected != self._RUNTIME_VA  # the shift genuinely moves it
        facts = _facts(
            symbols={"printk": self._RUNTIME_VA}, entry_count=1, va_pa_delta=None
        )
        symbols: dict[str, int] = {"init_task": 1}
        _merge(
            monkeypatch, symbols, missing=["printk"],
            carve=lambda *a, **k: (facts, None), kaslr_shift=self._SHIFT,
        )

        assert symbols["printk"] == expected

    def test_modules_va_is_deshifted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        expected = _ARCH.deshift_va(self._RUNTIME_VA, self._SHIFT)
        assert expected != self._RUNTIME_VA
        facts = _facts(symbols={}, entry_count=1)
        symbols: dict[str, int] = {"init_task": 1}
        result = _merge(
            monkeypatch, symbols, missing=["modules"],
            carve=lambda *a, **k: (facts, None),
            recover=lambda *a, **k: (self._RUNTIME_VA, MODULE_LIST_PROVENANCE),
            kaslr_shift=self._SHIFT,
        )

        assert symbols["modules"] == expected
        assert result.metadata[MODULES_SYMBOL_KEY]["address"] == expected


class TestPhysicalPointerReader:
    """The injected `read_ptr` answers None off the image instead of raising.

    A ring walk that steps past the dump must stop cleanly, so the reader the
    module-list recovery is handed converts `OutOfBoundsError` into None rather
    than letting it propagate.
    """

    def test_reads_a_pointer_and_answers_none_past_the_end(self) -> None:
        from pakunoda.errors import OutOfBoundsError

        class _Dump:
            def read_u64(self, phys: int, endian: Any) -> int:
                if phys >= 0x1000:
                    raise OutOfBoundsError("past the end")
                return 0xABCD

            def read_u32(self, phys: int, endian: Any) -> int:  # unused on 64-bit
                raise AssertionError("64-bit arch must use read_u64")

        read_ptr = _physical_pointer_reader(_Dump(), _ARCH)  # type: ignore[arg-type]
        assert read_ptr(0x0) == 0xABCD
        assert read_ptr(0x1000) is None


class TestVersionHintPlumbing:
    """The carve receives the recovered release, and "" arrives as None.

    `carve_ksymtab` takes a `version_hint` so it can prefer the ``__ksymtab``
    layout that release used -- the format changed twice across the range this
    tool covers. The pipeline passes ``result.kernel_version or None``, and both
    halves of that expression matter: the release must reach the carve at all,
    and an *empty* release -- the state a run that never identified a kernel is
    left in -- must arrive as None, "unstated", rather than as ``""``, a release
    that matches nothing. Deleting the argument outright used to fail no test,
    because the carve stubs swallow ``**kwargs``.
    """

    @staticmethod
    def _capturing_carve() -> tuple[dict[str, Any], Any]:
        """A declining carve stub that records the keyword arguments given."""
        seen: dict[str, Any] = {}

        def _stub(*a: Any, **k: Any) -> Any:
            seen.update(k)
            return None, "no table"

        return seen, _stub

    def test_the_recovered_release_is_passed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen, carve = self._capturing_carve()

        _merge(
            monkeypatch, {}, missing=["printk"], carve=carve,
            kernel_version="5.15.0",
        )

        assert seen["version_hint"] == "5.15.0"

    def test_an_empty_release_arrives_as_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen, carve = self._capturing_carve()

        _merge(monkeypatch, {}, missing=["printk"], carve=carve, kernel_version="")

        assert seen["version_hint"] is None

    def test_the_inferred_address_width_is_passed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The de-shift's width reaches the carve, not just the release.

        The release and the width are the two halves of one key, and the width
        was the half that never travelled: every value gate in the carve asks
        where the kernel image is, and on a 39-bit arm64 build the answer moves
        by 0x7fc000000000. `_scan_live_kallsyms` publishes the width into
        `result.metadata` before this rung runs, so the wiring reads it back
        with `inferred_va_bits`.
        """
        seen, carve = self._capturing_carve()

        _merge(monkeypatch, {}, missing=["printk"], carve=carve, va_bits=39)

        assert seen["va_bits"] == 39

    def test_an_unpublished_width_arrives_as_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No published width is None -- the architecture's own default.

        The de-shift publishes no width when it inferred none, and on the two
        paths through `_scan_live_kallsyms` that never reach `apply_report` the
        key is absent entirely. Both must arrive as None, which is exactly the
        behaviour this rung had before the width was threaded at all.
        """
        seen, carve = self._capturing_carve()

        _merge(monkeypatch, {}, missing=["printk"], carve=carve)

        assert seen["va_bits"] is None


class TestKsymtabVaPaDelta:
    """`_ksymtab_va_pa_delta` is the single reader of the self-derived delta.

    Two later rungs ask it the same question and read the answer differently,
    so it is pinned directly here rather than only through those call sites.
    """

    def test_none_when_no_ksymtab_rung_ran(self) -> None:
        result = PipelineResult(kernel_version="4.9.0")
        assert result.ksymtab is None
        assert _ksymtab_va_pa_delta(result) is None

    def test_returns_the_carved_delta_when_present(self) -> None:
        result = PipelineResult(kernel_version="4.9.0")
        result.ksymtab = _facts(symbols={"init_task": 0x1234}, entry_count=1)
        assert _ksymtab_va_pa_delta(result) == _DELTA

    def test_passes_through_a_ksymtab_that_derived_no_delta(self) -> None:
        result = PipelineResult(kernel_version="4.9.0")
        result.ksymtab = _facts(
            symbols={"init_task": 0x1234},
            entry_count=1,
            layout=LAYOUT_PREL32_V3,
            va_pa_delta=None,
        )
        assert _ksymtab_va_pa_delta(result) is None


class TestBtfBranchReachability:
    """The rung must be reachable with BTF present, and free when it is idle.

    ``EXPORT_SYMBOL`` is gated on ``CONFIG_MODULES``, not on
    ``CONFIG_KALLSYMS``, so ``__ksymtab`` is the only symbol source that
    survives a fully stripped kernel. A stripped kernel built with
    ``CONFIG_DEBUG_INFO_BTF=y`` takes the BTF branch, and the call used to
    exist only on the no-BTF one -- so the rung was absent from the single
    regime that has nothing else left. What keeps the happy path fast is the
    cost gate `TestCostGate` pins, not the branch, and both halves of that are
    asserted here through a whole `Pipeline.run`.
    """

    @staticmethod
    def _run_btf_branch(symbols: dict[str, int]) -> MagicMock:
        """Drive a full BTF-branch run and report whether `carve_ksymtab` ran.

        Stubs the same collaborators the other BTF-path suites do, so what is
        under test is the reachability of the call and nothing else. The carve
        answers ``(None, reason)`` -- a declined carve -- because the wiring
        after a successful carve already has its own tests above; here the only
        question is whether the carve was reached at all.
        """
        carve = MagicMock(return_value=(None, KSYMTAB_NO_TABLE_WARNING))
        with (
            patch("pakunoda.pipeline.MemoryDump") as mock_dump,
            patch("pakunoda.pipeline.LinuxBannerScanner") as mock_banner,
            patch("pakunoda.pipeline.DTBScanner") as mock_dtb,
            patch("pakunoda.pipeline.BTFScanner") as mock_btf,
            patch("pakunoda.pipeline.BTFParser") as mock_parser,
            patch("pakunoda.pipeline.KallsymsScanner") as mock_kallsyms,
            patch("pakunoda.pipeline.ISFGenerator") as mock_generator,
            patch("pakunoda.pipeline.validate_isf") as mock_validate,
            patch("pakunoda.pipeline.carve_ksymtab", carve),
        ):
            mock_dump.return_value = mock_dump_context()
            mock_banner.return_value.scan.return_value = [banner_result()]
            mock_dtb.return_value.can_run.return_value = False
            mock_btf.return_value.scan.return_value = [btf_result()]
            mock_parser.return_value.parse.return_value = mock_type_table()
            mock_kallsyms.return_value.can_run.return_value = True
            mock_kallsyms.return_value.scan.return_value = [
                kallsyms_result(symbols=dict(symbols))
            ]
            mock_generator.return_value.generate.return_value = mock_type_store()
            mock_validate.return_value = ValidationResult(is_valid=True)

            Pipeline().run(
                Path("/fake/dump.raw"), PakunodaConfig(arch="x86_64"),
            )
        return carve

    def test_a_stripped_kernel_with_btf_still_reaches_the_carve(self) -> None:
        """The regime the rung exists for: BTF present, symbol table hollow."""
        carve = TestBtfBranchReachability._run_btf_branch({"_stext": 0x1000})
        carve.assert_called_once()

    def test_the_btf_plus_kallsyms_happy_path_never_carves(self) -> None:
        """A satisfied table closes the gate, so the ~24s budget is untouched.

        This is the assertion that makes putting the call on the BTF branch
        safe. Without it the rung would add a full-dump sweep to every
        ordinary dump in the corpus.
        """
        satisfied = {
            name: 0xFFFF_FFFF_8100_0000 + index * 0x1000
            for index, name in enumerate(VOL3_REQUIRED_SYMBOLS)
        }
        carve = TestBtfBranchReachability._run_btf_branch(satisfied)
        carve.assert_not_called()


class TestSuppliableGate:
    """The BTF branch only carves for names ``__ksymtab`` could actually hold.

    The rung is cost-gated on "some required symbol is still missing", which
    on ``debian-12_6.1.0-28-arm64`` was true for ``_text``, ``clear_idx`` and
    ``log_buf`` -- none of them ``EXPORT_SYMBOL``ed on any of the 18
    ground-truth ISFs measured for `KSYMTAB_SUPPLIABLE`. The carve spent
    81.7 s (34.95 s -> 121.80 s) sweeping the dump, rejected with "no
    ``__ksymtab`` array found before strings blob", and adopted zero symbols.
    `require_suppliable` intersects the unsatisfied set with the exported one
    so that run never starts.
    """

    _UNEXPORTABLE = ["_text", "clear_idx", "log_buf"]

    def test_closes_when_every_gap_is_unexportable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The measured real case: 82 s bought nothing, so it is not spent."""
        def _boom(*a: Any, **k: Any) -> Any:
            raise AssertionError("carve_ksymtab must not be called")

        result = _merge(
            monkeypatch, {"init_task": 1},
            missing=list(TestSuppliableGate._UNEXPORTABLE),
            carve=_boom, require_suppliable=True,
        )

        assert result.ksymtab is None
        assert KSYMTAB_ADOPTED_KEY not in result.metadata
        assert "ksymtab" not in result.timings

    def test_opens_when_one_gap_is_exported(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A single exported name among the leftovers is a real reason to look."""
        carve = MagicMock(return_value=(None, KSYMTAB_NO_TABLE_WARNING))

        result = _merge(
            monkeypatch, {"_stext": 1},
            missing=[*TestSuppliableGate._UNEXPORTABLE, "init_task"],
            carve=carve, require_suppliable=True,
        )

        carve.assert_called_once()
        assert "ksymtab" in result.timings

    def test_no_btf_branch_keeps_the_looser_gate(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Default False: the same unexportable set still carves off the BTF path.

        That branch has already committed to a full-dump scan and is the one
        where ``CONFIG_KALLSYMS=n`` leaves the export table as the only symbol
        source, so it must not be talked out of a speculative attempt.
        """
        carve = MagicMock(return_value=(None, KSYMTAB_NO_TABLE_WARNING))

        result = _merge(
            monkeypatch, {"init_task": 1},
            missing=list(TestSuppliableGate._UNEXPORTABLE), carve=carve,
        )

        carve.assert_called_once()
        assert "ksymtab" in result.timings


class TestSuppliableSet:
    """`KSYMTAB_SUPPLIABLE` is a claim about `VOL3_REQUIRED_SYMBOLS`.

    The two lists are maintained independently -- the set below is measured
    against ground-truth ISFs, the tuple is what a complete profile owes
    Volatility -- so a name in one and not the other is a typo, not a fact,
    and the gate would silently never fire for it.
    """

    def test_every_suppliable_name_is_required(self) -> None:
        assert KSYMTAB_SUPPLIABLE <= set(VOL3_REQUIRED_SYMBOLS)

    def test_the_measured_unexportable_names_are_absent(self) -> None:
        """The three that cost 82 s on debian-12 arm64 must stay out."""
        assert not KSYMTAB_SUPPLIABLE & {"_text", "clear_idx", "log_buf"}


class TestBannerWindowPlumbing:
    """The carve is told where the banner is, and only when that is known.

    ``__ksymtab_strings`` shares ``.rodata`` with ``linux_banner``, so the carve
    sweeps banner-local windows before the whole image -- 91 % of its cost is
    that sweep, 79 s of an 88 s carve on an 8.5 GB capture. The hint is a speed
    input and never an evidence one: the whole-image sweep is still the last
    tier, so a hint that is wrong costs two narrow sweeps and changes no answer.
    What the wiring must get right is only that the address it passes is the
    *verified* ``.rodata`` copy, which is exactly what `_banner_phys` returns or
    declines to guess at.
    """

    @staticmethod
    def _capturing_carve() -> tuple[dict[str, Any], Any]:
        seen: dict[str, Any] = {}

        def _stub(*a: Any, **k: Any) -> Any:
            seen.update(k)
            return None, "no table"

        return seen, _stub

    def test_the_verified_banner_offset_is_passed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen, carve = self._capturing_carve()
        banner = banner_result(offset=0x4B00_0180)

        _merge(
            monkeypatch, {}, missing=["printk"], carve=carve,
            scan_results=[banner], banner_bytes=banner.data,
        )

        assert seen["banner_phys_hints"] == (0x4B00_0180,)

    def test_no_banner_leaves_the_carve_sweeping_the_whole_image(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen, carve = self._capturing_carve()

        _merge(monkeypatch, {}, missing=["printk"], carve=carve)

        assert seen["banner_phys_hints"] == ()

    def test_an_unmatched_candidate_is_not_guessed_at(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two candidates and neither spelling the chosen banner: no hint.

        `_banner_phys` refuses to name one, and the wiring must forward that
        refusal rather than reach for ``scan_results[0]``. A dmesg or
        page-cache copy can sit gigabytes from ``.rodata`` -- measured, 5,463 MB
        on one Debian 10 capture -- so a guessed hint would spend both narrow
        tiers on bytes that cannot hold the table.
        """
        seen, carve = self._capturing_carve()

        _merge(
            monkeypatch, {}, missing=["printk"], carve=carve,
            scan_results=[banner_result(offset=0x1000), banner_result(offset=0x9000)],
            banner_bytes=b"Linux version 9.9.9 (nobody@nowhere) #1",
        )

        assert seen["banner_phys_hints"] == ()
