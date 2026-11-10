"""Pipeline wiring for the ``__ksymtab`` carve (Ladder B rung 3).

`carve_ksymtab` and `recover_modules_symbol` were in the tree and tested but
nothing in the pipeline called them. These tests pin the four decisions the
wiring makes: when the carve is worth its full-dump cost, what it is allowed to
fill, what survives a carve that finds nothing, and when the module-list
recovery rides along -- whenever the carve ends up holding an image delta at
all, whether the ``abs64`` layout self-derived it or a PREL32 carve echoed back
one supplied from the vmcoreinfo note, its outcome recorded whether the head
was adopted or refused.
"""

from __future__ import annotations

from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any
from unittest.mock import MagicMock, patch

from pakunoda.arch.registry import AARCH64, X86_64
from pakunoda.config import PakunodaConfig
from pakunoda.core.constants import KSYMTAB_SUPPLIABLE, VOL3_REQUIRED_SYMBOLS
from pakunoda.core.deshift import KALLSYMS_VA_BITS_KEY
from pakunoda.core.reads import phys_word_reader
from pakunoda.core.symbol_invariants import AddressClass
from pakunoda.core.vmcoreinfo import VMCoreinfoFacts
from pakunoda.generators.isf_validator import ValidationResult
from pakunoda.parsers.btf.parser import BTFDataSec
from pakunoda.pipeline import Pipeline, PipelineResult
from pakunoda.pipeline_stages import post_merge as post_merge_stage
from pakunoda.pipeline_stages import table_carves
from pakunoda.pipeline_stages.kaslr import _ksymtab_va_pa_delta, _usable_note_image_delta
from pakunoda.pipeline_stages.keys import (
    KSYMTAB_ADOPTED_KEY,
    KSYMTAB_PERCPU_PROVENANCE,
    KSYMTAB_VERIFICATION_KEY,
    MODULES_SYMBOL_KEY,
    VERIFICATION_FRAME_LINK,
)
from pakunoda.pipeline_stages.table_carves import _attempt_modules_after_ksymtab
from pakunoda.recovery.ksymtab import (
    KSYMTAB_NO_TABLE_WARNING,
    LAYOUT_ABS64,
    LAYOUT_PREL32_V3,
    KsymtabFacts,
)
from pakunoda.recovery.ksymtab import PROVENANCE as KSYMTAB_PROVENANCE
from pakunoda.recovery.module_list import MODULE_LIST_NO_TRANSLATION_WARNING
from pakunoda.recovery.module_list import PROVENANCE as MODULE_LIST_PROVENANCE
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

    from pakunoda.arch.base import ArchDefinition

_ARCH = X86_64
_CONFIG = PakunodaConfig()
#: The verification config: identical but for the one flag, so a case that
#: passes it differs from its default-path twin in exactly that bit.
_VERIFY = PakunodaConfig(verify_data_symbol_recovery=True)
_DELTA = 0xFFFF_FFFF_8000_0000


def _facts(
    *,
    symbols: Mapping[str, int],
    entry_count: int,
    layout: str = LAYOUT_ABS64,
    va_pa_delta: int | None = _DELTA,
    percpu_symbols: Mapping[str, int] = MappingProxyType({}),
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
        percpu_symbols=percpu_symbols,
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
    classes: dict[str, AddressClass] | None = None,
    percpu: BTFDataSec | None = None,
    scan_results: Sequence[Any] = (),
    banner_bytes: bytes | None = None,
    vmcoreinfo: VMCoreinfoFacts | None = None,
    arch: ArchDefinition = _ARCH,
    config: PakunodaConfig = _CONFIG,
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
    *scan_results* and *banner_bytes* are what `settled_banner_phys` reads to resolve
    the banner window the carve searches first; both default to "no banner
    was found", which is the state every case written before them assumed.
    *vmcoreinfo* is the note the run merged, and the only source of an image
    delta this early; it defaults to None, the no-BTF branch's state, so every
    case written before it keeps its delta-free carve. *classes* is the run's
    address-class map, and defaults to None -- the no-BTF branch's deliberate
    decline, since nothing on that leg layout-checks the table this rung
    fills. *percpu* is the BTF ``.data..percpu`` DATASEC the carve reads to
    name per-CPU exports, and likewise defaults to None: the no-BTF branch has
    no BTF blob to take one from. *arch* is the
    architecture the rung reasons with, and defaults to `_ARCH` (x86_64)
    because only the note's delta keys differ by architecture. *config*
    defaults to `_CONFIG`, the production one, so every case written before
    the verification flag keeps its gating exactly.
    """
    monkeypatch.setattr(
        "pakunoda.core.constants.unsatisfied_required_symbols",
        lambda *a, **k: missing,
    )
    monkeypatch.setattr(table_carves, "carve_ksymtab", carve)

    def _forbidden(*a: Any, **k: Any) -> Any:
        raise AssertionError("recover_modules_symbol must not be called")

    monkeypatch.setattr(
        "pakunoda.pipeline_stages.table_carves.recover_modules_symbol", recover or _forbidden
    )
    result = PipelineResult(kernel_version=kernel_version)
    result.scan_results = list(scan_results)
    result.banner_bytes = banner_bytes
    result.vmcoreinfo = vmcoreinfo
    if va_bits is not None:
        result.metadata[KALLSYMS_VA_BITS_KEY] = va_bits
    dump = MagicMock(name="dump")
    table_carves._merge_ksymtab(
        result,
        dump,
        arch,
        config,
        symbols,
        kaslr_shift,
        classes=classes,
        percpu=percpu,
        require_suppliable=require_suppliable,
    )
    # The no-BTF caller's follow-up: the modules sweep moved out of the rung.
    if not require_suppliable:
        _attempt_modules_after_ksymtab(result, dump, arch, config, symbols, kaslr_shift)
    return result


class TestCostGate:
    """A satisfied required-symbol set skips the full-dump carve entirely."""

    def test_no_missing_symbols_never_carves(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _boom(*a: Any, **k: Any) -> Any:
            raise AssertionError("carve_ksymtab must not be called")

        result = _merge(monkeypatch, {"init_task": 1}, missing=[], carve=_boom)

        assert result.ksymtab is None
        assert KSYMTAB_ADOPTED_KEY not in result.metadata
        assert "ksymtab" not in result.timings


class TestHappyAdopt:
    """A resolved table fills gaps only and records what it contributed."""

    def test_gaps_filled_existing_untouched(self, monkeypatch: pytest.MonkeyPatch) -> None:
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
            monkeypatch,
            symbols,
            missing=["printk"],
            carve=lambda *a, **k: (None, reason),
        )

        assert result.ksymtab is None
        assert KSYMTAB_ADOPTED_KEY not in result.metadata
        assert symbols == {"init_task": 0xDEAD}
        assert any(reason in w for w in result.warnings)


class TestHybridPrel32NoDelta:
    """A located-but-unnamed PREL32 table is recorded, and modules is not tried."""

    def test_records_extent_without_symbols(self, monkeypatch: pytest.MonkeyPatch) -> None:
        facts = _facts(symbols={}, entry_count=10, layout=LAYOUT_PREL32_V3, va_pa_delta=None)
        # recover left None: the default forbidden stub asserts it is not reached.
        result = _merge(
            monkeypatch,
            {"init_task": 1},
            missing=["printk"],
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
            monkeypatch,
            {"init_task": 1},
            missing=["modules"],
            carve=lambda *a, **k: (_facts(symbols={"printk": 0x1}, entry_count=1), None),
            recover=_recover,
            va_bits=va_bits,
        )
        return seen

    def test_modules_adopted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        facts = _facts(symbols={"printk": 0x1}, entry_count=1)
        symbols = {"init_task": 1}
        result = _merge(
            monkeypatch,
            symbols,
            missing=["modules"],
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

    def test_modules_refused_does_not_break_ksymtab(self, monkeypatch: pytest.MonkeyPatch) -> None:
        facts = _facts(symbols={"printk": 0x1}, entry_count=1)
        symbols = {"init_task": 1}
        reason = MODULE_LIST_NO_TRANSLATION_WARNING.format(7)
        result = _merge(
            monkeypatch,
            symbols,
            missing=["modules"],
            carve=lambda *a, **k: (facts, None),
            recover=lambda *a, **k: (None, reason),
        )

        assert "modules" not in symbols
        assert result.metadata[MODULES_SYMBOL_KEY] == {"refused": reason}
        assert result.ksymtab is facts
        assert result.metadata[KSYMTAB_ADOPTED_KEY]["symbols"] == ["printk"]

    def test_a_prel32_carve_with_a_supplied_delta_also_rides_along(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The gate is the delta, not the layout, and now two sources give one.

        Before the vmcoreinfo delta reached this rung the only carve that ended
        with one was ``abs64``'s self-derive, so the ride-along was in practice
        an ``abs64``-only scan. A note-supplied delta puts a PREL32 carve in the
        same position, and the ride-along must fire there too -- the list head
        is in the kernel-image window either way and the layout says nothing
        about whether it can be translated.
        """
        facts = _facts(
            symbols={"printk": 0x1},
            entry_count=1,
            layout=LAYOUT_PREL32_V3,
            va_pa_delta=0xFFFF_FFFE_43C0_0000,
        )
        symbols = {"init_task": 1}
        result = _merge(
            monkeypatch,
            symbols,
            missing=["modules"],
            carve=lambda *a, **k: (facts, None),
            recover=lambda *a, **k: (0xCAFE, MODULE_LIST_PROVENANCE),
        )

        assert symbols["modules"] == 0xCAFE
        assert result.metadata[MODULES_SYMBOL_KEY]["address"] == 0xCAFE

    def test_a_prel32_carve_without_a_delta_still_skips_the_recovery(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No delta, no translation, no scan -- the cost gate that still holds."""
        facts = _facts(symbols={}, entry_count=10, layout=LAYOUT_PREL32_V3, va_pa_delta=None)
        result = _merge(
            monkeypatch,
            {"init_task": 1},
            missing=["modules"],
            carve=lambda *a, **k: (facts, None),
        )

        assert MODULES_SYMBOL_KEY not in result.metadata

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

    def test_ksymtab_symbols_are_deshifted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        expected = _ARCH.deshift_va(self._RUNTIME_VA, self._SHIFT)
        assert expected != self._RUNTIME_VA  # the shift genuinely moves it
        facts = _facts(symbols={"printk": self._RUNTIME_VA}, entry_count=1, va_pa_delta=None)
        symbols: dict[str, int] = {"init_task": 1}
        _merge(
            monkeypatch,
            symbols,
            missing=["printk"],
            carve=lambda *a, **k: (facts, None),
            kaslr_shift=self._SHIFT,
        )

        assert symbols["printk"] == expected

    def test_the_measured_init_task_lands_on_its_system_map_address(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The whole delta path, end to end, in measured literals.

        The CentOS note's ``phys_base`` resolves ``init_task`` to the runtime
        VA below; the note's ``KERNELOFFSET`` takes it to the address
        System.map records byte-exactly. Both are written out, so neither the
        delta's sign nor the de-shift's direction can be agreed with by a
        recomputation.
        """
        facts = _facts(
            symbols={"init_task": 0xFFFF_FFFF_8EE1_4A40},
            entry_count=1,
            layout=LAYOUT_PREL32_V3,
            va_pa_delta=0xFFFF_FFFE_43C0_0000,
        )
        symbols: dict[str, int] = {}
        _merge(
            monkeypatch,
            symbols,
            missing=["init_task"],
            carve=lambda *a, **k: (facts, None),
            recover=lambda *a, **k: (None, None),
            kaslr_shift=0xC20_0000,
        )

        assert symbols["init_task"] == 0xFFFF_FFFF_82C1_4A40

    def test_modules_va_is_deshifted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        expected = _ARCH.deshift_va(self._RUNTIME_VA, self._SHIFT)
        assert expected != self._RUNTIME_VA
        facts = _facts(symbols={}, entry_count=1)
        symbols: dict[str, int] = {"init_task": 1}
        result = _merge(
            monkeypatch,
            symbols,
            missing=["modules"],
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
    than letting it propagate; any other error still propagates.
    """

    def test_reads_a_pointer_and_answers_none_past_the_end(self) -> None:
        import pytest

        from pakunoda.errors import MemoryMapError, OutOfBoundsError

        class _Dump:
            def read(self, phys: int, size: int) -> bytes:
                assert size == 8, "64-bit arch must read 8 bytes"
                if phys >= 0x2000:
                    raise MemoryMapError("closed")
                if phys >= 0x1000:
                    raise OutOfBoundsError("past the end")
                return (0xABCD).to_bytes(8, "little")

        read_ptr = phys_word_reader(_Dump(), _ARCH, swallow=(OutOfBoundsError,))  # type: ignore[arg-type]
        assert read_ptr(0x0) == 0xABCD
        assert read_ptr(0x1000) is None
        with pytest.raises(MemoryMapError):
            read_ptr(0x2000)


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

    def test_the_recovered_release_is_passed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = self._capturing_carve()

        _merge(
            monkeypatch,
            {},
            missing=["printk"],
            carve=carve,
            kernel_version="5.15.0",
        )

        assert seen["version_hint"] == "5.15.0"

    def test_an_empty_release_arrives_as_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = self._capturing_carve()

        _merge(monkeypatch, {}, missing=["printk"], carve=carve, kernel_version="")

        assert seen["version_hint"] is None

    def test_the_inferred_address_width_is_passed(self, monkeypatch: pytest.MonkeyPatch) -> None:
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

    def test_an_unpublished_width_arrives_as_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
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
    """`_ksymtab_va_pa_delta` is the single reader of the carve's image delta.

    Not only of a self-derived one. The ``abs64`` layout works its delta out
    for itself, but a PREL32 carve echoes back whatever delta it was handed --
    so since the vmcoreinfo note reaches this rung, a note-bearing PREL32 dump
    answers here too. Two later rungs ask this the same question and read the
    answer differently, so it is pinned directly here rather than only through
    those call sites.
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


def _note(
    *, kernel_offset: int, numbers: dict[str, int], osrelease: str = "3.10.0"
) -> VMCoreinfoFacts:
    """A merged vmcoreinfo note carrying just the fields this rung reads."""
    return VMCoreinfoFacts(
        osrelease=osrelease,
        kernel_offset=kernel_offset,
        symbols={},
        numbers=numbers,
        page_size=4096,
        cross_validated=True,
        compared_symbols=0,
    )


class TestUsableNoteImageDelta:
    """`_usable_note_image_delta` decides, alone, whether the delta may be used.

    The withholding test is a conjunction of three independent conditions, and
    the class below can only reach it through the whole rung. Each conjunct is
    therefore pinned here against the helper directly, so that dropping any one
    of them fails a test that names it.

    Every literal is the measured CentOS capture: ``NUMBER(phys_base)``
    ``5305794560`` (0x13c400000), ``KERNELOFFSET=0xc200000``, and the delta
    ``0xffffffff80000000 - 5305794560 == 0xfffffffe43c00000``.
    """

    #: The delta itself is deliberately not a constant here: every assertion
    #: below writes ``0xfffffffe43c00000`` out, so a test cannot agree with a
    #: subtraction that ran the wrong way round.
    _PHYS_BASE = 5305794560
    _KERNEL_OFFSET = 0xC20_0000

    @staticmethod
    def _result(note: VMCoreinfoFacts | None) -> PipelineResult:
        result = PipelineResult(kernel_version="3.10.0")
        result.vmcoreinfo = note
        return result

    def test_no_note_means_no_delta(self) -> None:
        """The no-BTF branch's state: this rung runs before any note is merged."""
        assert _usable_note_image_delta(self._result(None), _ARCH, 0) is None

    def test_a_note_without_phys_base_states_no_delta(self) -> None:
        """x86_64 reads ``phys_base``; a note lacking it publishes no delta."""
        note = _note(kernel_offset=self._KERNEL_OFFSET, numbers={"VA_BITS": 48})
        assert _usable_note_image_delta(self._result(note), _ARCH, self._KERNEL_OFFSET) is None

    def test_a_note_with_nothing_to_withhold_says_nothing(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The ``image_delta is not None`` conjunct, which nothing else pins.

        It cannot change the answer -- both paths return None -- so the return
        value alone cannot tell whether it is there. What it guards is the
        claim: without it, a note that published no delta at all trips the
        withholding branch and announces a withholding of ``None``, which
        `logging` then fails to render against ``%#x`` (measured: "--- Logging
        error --- ... TypeError" on stderr, the record dropped). A reader
        chasing a missing symbol table would be told the delta was refused
        when in truth there never was one.
        """
        note = _note(kernel_offset=self._KERNEL_OFFSET, numbers={"VA_BITS": 48})
        with caplog.at_level("DEBUG", logger="pakunoda.pipeline"):
            assert _usable_note_image_delta(self._result(note), _ARCH, 0) is None
        assert not [r for r in caplog.records if "withholding" in r.msg]

    def test_an_established_slide_lets_the_delta_through(self) -> None:
        note = _note(
            kernel_offset=self._KERNEL_OFFSET,
            numbers={"phys_base": self._PHYS_BASE},
        )
        assert (
            _usable_note_image_delta(self._result(note), _ARCH, self._KERNEL_OFFSET)
            == 0xFFFF_FFFE_43C0_0000
        )

    def test_a_slid_note_is_withheld_when_no_slide_was_established(self) -> None:
        """The safety case: a stated slide with nothing in hand to undo it.

        `deshift_symbols` is the identity at a zero slide, so handing the delta
        over here would name 2,136 runtime-frame addresses in a link-frame
        table, each wrong by exactly ``KERNELOFFSET`` -- with no kallsyms left
        on this dump to contradict them.
        """
        note = _note(
            kernel_offset=self._KERNEL_OFFSET,
            numbers={"phys_base": self._PHYS_BASE},
        )
        assert _usable_note_image_delta(self._result(note), _ARCH, 0) is None

    def test_a_negative_slide_is_also_no_slide(self) -> None:
        """``<= 0`` mirrors `deshift_va`, which is the identity below zero too.

        A negative shift counts as "established" by
        `kaslr._established_kaslr_slide`'s truthiness test, but the de-shift
        it would reach does nothing -- so the delta must still be withheld.
        """
        note = _note(
            kernel_offset=self._KERNEL_OFFSET,
            numbers={"phys_base": self._PHYS_BASE},
        )
        assert _usable_note_image_delta(self._result(note), _ARCH, -0xC20_0000) is None

    def test_a_kaslr_disabled_kernel_still_gets_its_delta(self) -> None:
        """``KERNELOFFSET=0`` is a stated zero, not a missing slide.

        With no relocation the runtime frame *is* the link frame, so nothing
        needs de-shifting and withholding would cost the carve its names.
        """
        note = _note(kernel_offset=0, numbers={"phys_base": self._PHYS_BASE})
        assert _usable_note_image_delta(self._result(note), _ARCH, 0) == 0xFFFF_FFFE_43C0_0000


class TestVmcoreinfoImageDelta:
    """The note's image delta reaches the carve -- and only in the right frame.

    On a ``CONFIG_KALLSYMS=n`` dump the note is the only source of a VA/PA
    delta at this rung: ``init_task``'s self-referential `list_head` is carved
    later, and only the ``abs64`` layout self-derives. Without it a PREL32
    carve locates the export table and names nothing.

    Every literal here was measured on the CentOS capture the change exists
    for: ``NUMBER(phys_base)=5305794560``, ``KERNELOFFSET=0xc200000``, and
    ``init_task`` at runtime ``0xffffffff8ee14a40`` against System.map's
    ``0xffffffff82c14a40``.
    """

    _PHYS_BASE = 5305794560
    _DELTA = 0xFFFF_FFFE_43C0_0000
    _KERNEL_OFFSET = 0xC20_0000

    def test_the_notes_phys_base_becomes_the_carves_delta(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen, carve = TestVersionHintPlumbing._capturing_carve()

        _merge(
            monkeypatch,
            {},
            missing=["printk"],
            carve=carve,
            kaslr_shift=self._KERNEL_OFFSET,
            vmcoreinfo=_note(
                kernel_offset=self._KERNEL_OFFSET,
                numbers={"phys_base": self._PHYS_BASE},
            ),
        )

        assert seen["va_pa_delta"] == self._DELTA

    def test_no_note_leaves_the_carve_delta_free(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The no-BTF branch's state: it reaches this rung before any note."""
        seen, carve = TestVersionHintPlumbing._capturing_carve()

        _merge(monkeypatch, {}, missing=["printk"], carve=carve, vmcoreinfo=None)

        assert seen["va_pa_delta"] is None

    def test_a_note_without_phys_base_states_no_delta(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen, carve = TestVersionHintPlumbing._capturing_carve()

        _merge(
            monkeypatch,
            {},
            missing=["printk"],
            carve=carve,
            kaslr_shift=self._KERNEL_OFFSET,
            vmcoreinfo=_note(kernel_offset=self._KERNEL_OFFSET, numbers={"VA_BITS": 48}),
        )

        assert seen["va_pa_delta"] is None

    def test_an_aarch64_note_supplies_kimage_voffset(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The key is the architecture's to name, and arm64 names another one."""
        seen, carve = TestVersionHintPlumbing._capturing_carve()

        _merge(
            monkeypatch,
            {},
            missing=["printk"],
            carve=carve,
            arch=AARCH64,
            kaslr_shift=0x1_0000_0000,
            kernel_version="6.1.0",
            vmcoreinfo=_note(
                kernel_offset=0x1_0000_0000,
                numbers={"kimage_voffset": 0xFFFF_7FFE_3440_0000},
                osrelease="6.1.0",
            ),
        )

        assert seen["va_pa_delta"] == 0xFFFF_7FFE_3440_0000

    def test_a_slid_note_is_withheld_when_no_slide_was_established(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The frame-coupling guard, and the reason the guard exists.

        ``phys_base`` states where the kernel was *loaded*, so the delta names
        runtime VAs. `deshift_symbols` is the identity at a zero slide, so
        handing the delta over here would adopt 2,136 addresses each wrong by
        exactly ``KERNELOFFSET`` -- and on the dump this matters for there is
        no kallsyms left to contradict them. The note says the kernel moved;
        with nothing to move it back, the delta is refused.
        """
        seen, carve = TestVersionHintPlumbing._capturing_carve()

        _merge(
            monkeypatch,
            {},
            missing=["printk"],
            carve=carve,
            kaslr_shift=0,
            vmcoreinfo=_note(
                kernel_offset=self._KERNEL_OFFSET,
                numbers={"phys_base": self._PHYS_BASE},
            ),
        )

        assert seen["va_pa_delta"] is None

    def test_a_kaslr_disabled_kernel_still_gets_its_delta(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``KERNELOFFSET=0`` is not a missing slide: it is a stated zero.

        With no relocation the runtime frame *is* the link frame, so nothing
        needs de-shifting and withholding the delta would cost the carve its
        names for no reason. The guard therefore tests the note's offset, not
        the slide alone.
        """
        seen, carve = TestVersionHintPlumbing._capturing_carve()

        _merge(
            monkeypatch,
            {},
            missing=["printk"],
            carve=carve,
            kaslr_shift=0,
            vmcoreinfo=_note(kernel_offset=0, numbers={"phys_base": self._PHYS_BASE}),
        )

        assert seen["va_pa_delta"] == self._DELTA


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
            patch("pakunoda.pipeline_stages.discovery_wave.LinuxBannerScanner") as mock_banner,
            patch("pakunoda.pipeline_stages.discovery_wave.DTBScanner") as mock_dtb,
            patch("pakunoda.pipeline_stages.btf.BTFScanner") as mock_btf,
            patch("pakunoda.pipeline_stages.btf.BTFParser") as mock_parser,
            patch("pakunoda.pipeline_stages.kallsyms.KallsymsScanner") as mock_kallsyms,
            patch("pakunoda.pipeline.ISFGenerator") as mock_generator,
            patch("pakunoda.pipeline_stages.emit.validate_isf") as mock_validate,
            patch.object(table_carves, "carve_ksymtab", carve),
        ):
            mock_dump.return_value = mock_dump_context()
            mock_banner.return_value.scan.return_value = [banner_result()]
            mock_dtb.return_value.can_run.return_value = False
            mock_btf.return_value.scan.return_value = [btf_result()]
            mock_parser.return_value.parse.return_value = mock_type_table()
            mock_kallsyms.return_value.can_run.return_value = True
            mock_kallsyms.return_value.scan.return_value = [kallsyms_result(symbols=dict(symbols))]
            mock_generator.return_value.generate.return_value = mock_type_store()
            mock_validate.return_value = ValidationResult(is_valid=True)

            Pipeline().run(
                Path("/fake/dump.raw"),
                PakunodaConfig(arch="x86_64"),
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

    def test_closes_when_every_gap_is_unexportable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The measured real case: 82 s bought nothing, so it is not spent."""

        def _boom(*a: Any, **k: Any) -> Any:
            raise AssertionError("carve_ksymtab must not be called")

        result = _merge(
            monkeypatch,
            {"init_task": 1},
            missing=list(TestSuppliableGate._UNEXPORTABLE),
            carve=_boom,
            require_suppliable=True,
        )

        assert result.ksymtab is None
        assert KSYMTAB_ADOPTED_KEY not in result.metadata
        assert "ksymtab" not in result.timings

    def test_opens_when_one_gap_is_exported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A single exported name among the leftovers is a real reason to look."""
        carve = MagicMock(return_value=(None, KSYMTAB_NO_TABLE_WARNING))

        result = _merge(
            monkeypatch,
            {"_stext": 1},
            missing=[*TestSuppliableGate._UNEXPORTABLE, "init_task"],
            carve=carve,
            require_suppliable=True,
        )

        carve.assert_called_once()
        assert "ksymtab" in result.timings

    def test_no_btf_branch_keeps_the_looser_gate(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Default False: the same unexportable set still carves off the BTF path.

        That branch has already committed to a full-dump scan and is the one
        where ``CONFIG_KALLSYMS=n`` leaves the export table as the only symbol
        source, so it must not be talked out of a speculative attempt.
        """
        carve = MagicMock(return_value=(None, KSYMTAB_NO_TABLE_WARNING))

        result = _merge(
            monkeypatch,
            {"init_task": 1},
            missing=list(TestSuppliableGate._UNEXPORTABLE),
            carve=carve,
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
        assert KSYMTAB_SUPPLIABLE <= set(VOL3_REQUIRED_SYMBOLS)  # noqa: SIM300 - operand order kept: R251 does not alter assertion ASTs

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
    *verified* ``.rodata`` copy, which is exactly what `settled_banner_phys` returns or
    declines to guess at.
    """

    @staticmethod
    def _capturing_carve() -> tuple[dict[str, Any], Any]:
        seen: dict[str, Any] = {}

        def _stub(*a: Any, **k: Any) -> Any:
            seen.update(k)
            return None, "no table"

        return seen, _stub

    def test_the_verified_banner_offset_is_passed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = self._capturing_carve()
        banner = banner_result(offset=0x4B00_0180)

        _merge(
            monkeypatch,
            {},
            missing=["printk"],
            carve=carve,
            scan_results=[banner],
            banner_bytes=banner.data,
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

        `settled_banner_phys` refuses to name one, and the wiring must forward that
        refusal rather than reach for ``scan_results[0]``. A dmesg or
        page-cache copy can sit gigabytes from ``.rodata`` -- measured, 5,463 MB
        on one Debian 10 capture -- so a guessed hint would spend both narrow
        tiers on bytes that cannot hold the table.
        """
        seen, carve = self._capturing_carve()

        _merge(
            monkeypatch,
            {},
            missing=["printk"],
            carve=carve,
            scan_results=[banner_result(offset=0x1000), banner_result(offset=0x9000)],
            banner_bytes=b"Linux version 9.9.9 (nobody@nowhere) #1",
        )

        assert seen["banner_phys_hints"] == ()


class _RangelessDump:
    """A dump whose only feature is that it covers no physical range.

    Step 5.9 reads `MemoryDump.format.physical_ranges()` to bound the PHYSICAL
    class and nothing else, so an empty tuple is the honest stand-in: it is
    what that class reads as "no opinion", and neither of the two classes these
    cases exercise consults it at all.
    """

    class format:  # noqa: N801, A001 -- mirrors the attribute name it stands in for
        @staticmethod
        def physical_ranges() -> tuple[tuple[int, int], ...]:
            return ()


#: A `CONFIG_ABSOLUTE_PERCPU` offset as the ground-truth ISF spells it:
#: `current_task` on the target kernel, section-relative and unrebased.
_PERCPU_OFFSET = 0x1AD00


def _step_5_9(
    symbols: dict[str, int],
    classes: dict[str, AddressClass],
    percpu_span: int | None = None,
) -> tuple[dict[str, int], PipelineResult]:
    """Run Step 5.9 over *symbols* and return what survived, plus the report."""
    result = PipelineResult(kernel_version="6.1.0")
    kept = post_merge_stage._check_and_omit_layout_anomalies(
        result,
        _RangelessDump(),
        _ARCH,
        symbols,
        classes=classes,
        percpu_span=percpu_span,
    )
    return kept, result


class TestPercpuSurvivesStep59:
    """The class map is what keeps a per-CPU offset alive to reach the ISF.

    Step 5.9 reads a name absent from the map as `AddressClass.KERNEL_IMAGE`
    and `omit_anomalous_symbols` then *deletes* whatever that class convicts.
    A per-CPU offset is a small integer, not a kernel virtual address, so
    without a class stamped on it every per-CPU name the ``__ksymtab`` carve
    and the BTF ``.data..percpu`` DATASEC produce would be carved, merged,
    judged and silently dropped. These two cases pin both halves: the class
    rescues the offset, and the *default* still convicts an unclassed one.
    """

    def test_a_classed_percpu_offset_survives(self) -> None:
        kept, result = _step_5_9(
            {"current_task": _PERCPU_OFFSET},
            {"current_task": AddressClass.PERCPU_OFFSET},
        )

        assert kept == {"current_task": _PERCPU_OFFSET}
        assert not result.warnings

    def test_an_unclassed_small_address_is_still_deleted(self) -> None:
        """The KERNEL_IMAGE default is load-bearing and must not be weakened.

        The fix for the per-CPU avalanche is to *supply* a class, never to stop
        asking the question: an address that is not a kernel VA and carries no
        class is a recovery that returned garbage, and that is exactly what
        this check was written to catch.
        """
        kept, result = _step_5_9({"current_task": _PERCPU_OFFSET}, {})

        assert kept == {}
        assert any("not a kernel virtual address" in w for w in result.warnings)

    def test_a_percpu_offset_past_the_section_end_is_still_deleted(self) -> None:
        """The class narrows the question; it does not retire it.

        `percpu_offset_span` bounds the class whenever `__per_cpu_start` and
        `__per_cpu_end` are both in the table, and an offset outside that span
        is as wrong as a linear-map address is for a static symbol.
        """
        kept, _ = _step_5_9(
            {
                "__per_cpu_start": 0x0,
                "__per_cpu_end": 0x2CF28,
                "current_task": _PERCPU_OFFSET,
                "bogus_percpu": 0x9_0000,
            },
            {
                "__per_cpu_start": AddressClass.PERCPU_OFFSET,
                "__per_cpu_end": AddressClass.PERCPU_OFFSET,
                "current_task": AddressClass.PERCPU_OFFSET,
                "bogus_percpu": AddressClass.PERCPU_OFFSET,
            },
        )

        assert "current_task" in kept
        assert "bogus_percpu" not in kept

    def test_the_page_aligned_section_end_survives_a_btf_span(self) -> None:
        """A DATASEC size short of the padded `__per_cpu_end` must not drop it.

        Measured on RHEL 9 5.14: DATASEC size `0x36100`, `__per_cpu_end`
        `0x37000` after the linker's page padding.
        """
        kept, result = _step_5_9(
            {"__per_cpu_end": 0x3_7000},
            {"__per_cpu_end": AddressClass.PERCPU_OFFSET},
            percpu_span=0x3_6100,
        )

        assert kept == {"__per_cpu_end": 0x3_7000}
        assert not result.warnings


class TestPercpuExports:
    """The per-CPU half of a carve: a separate mapping, and a separate class.

    An `EXPORT_PER_CPU_SYMBOL` names a variable in a section linked at virtual
    zero, so its value is a small offset rather than an image address --
    measured, 37 of 12,026 entries on the 6.1 `CONFIG_KALLSYMS=n` image. The
    carve publishes those in `KsymtabFacts.percpu_symbols`, apart from
    `symbols`, because the two are addresses in different spaces. The wiring
    has to keep them apart for the same reason: an offset must not be
    de-shifted, and it must not be judged against the kernel-image floor.
    """

    _DATASEC = BTFDataSec(name=".data..percpu", size=0x2CF28, variables={"cpu_number": 0x159E0})

    def test_the_datasec_reaches_the_carve(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen, carve = TestVersionHintPlumbing._capturing_carve()

        _merge(monkeypatch, {}, missing=["printk"], carve=carve, percpu=self._DATASEC)

        assert seen["percpu_span"] == 0x2CF28
        assert seen["percpu_vars"] == {"cpu_number": 0x159E0}

    def test_no_datasec_declines_both(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The no-BTF branch's state, and today's behaviour exactly."""
        seen, carve = TestVersionHintPlumbing._capturing_carve()

        _merge(monkeypatch, {}, missing=["printk"], carve=carve)

        assert seen["percpu_span"] is None
        assert seen["percpu_vars"] is None

    def test_percpu_offsets_are_adopted_unshifted_and_classed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A slide does not apply to an offset, so it must not be subtracted."""
        classes: dict[str, AddressClass] = {}
        symbols: dict[str, int] = {}
        facts = _facts(
            symbols={"printk": 0xFFFF_FFFF_8110_0000 + 0x10_0000},
            entry_count=2,
            va_pa_delta=None,
            percpu_symbols={"cpu_number": 0x159E0},
        )

        result = _merge(
            monkeypatch,
            symbols,
            missing=["printk"],
            carve=lambda *a, **k: (facts, None),
            kaslr_shift=0x10_0000,
            classes=classes,
        )

        assert symbols["cpu_number"] == 0x159E0
        assert classes["cpu_number"] is AddressClass.PERCPU_OFFSET
        assert symbols["printk"] == 0xFFFF_FFFF_8110_0000
        assert "printk" not in classes
        assert result.metadata[KSYMTAB_ADOPTED_KEY]["percpu_symbols"] == ["cpu_number"]

    def test_kallsyms_keeps_its_own_percpu_answer(self, monkeypatch: pytest.MonkeyPatch) -> None:
        classes: dict[str, AddressClass] = {}
        symbols = {"cpu_number": 0x159E0}
        facts = _facts(
            symbols={},
            entry_count=1,
            va_pa_delta=None,
            percpu_symbols={"cpu_number": 0xDEAD},
        )

        result = _merge(
            monkeypatch,
            symbols,
            missing=["printk"],
            carve=lambda *a, **k: (facts, None),
            classes=classes,
        )

        assert symbols["cpu_number"] == 0x159E0
        assert classes == {}
        assert result.metadata[KSYMTAB_ADOPTED_KEY]["percpu_symbols"] == []

    def test_a_none_class_map_still_adopts(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The no-BTF branch declines the map; it does not decline the symbols."""
        symbols: dict[str, int] = {}
        facts = _facts(
            symbols={},
            entry_count=1,
            va_pa_delta=None,
            percpu_symbols={"cpu_number": 0x159E0},
        )

        _merge(
            monkeypatch,
            symbols,
            missing=["printk"],
            carve=lambda *a, **k: (facts, None),
            classes=None,
        )

        assert symbols == {"cpu_number": 0x159E0}


class TestVerificationLiftsTheCostGate:
    """The comparison needs the carve to run where kallsyms already answered.

    The cost gate is what makes this rung unmeasurable: it skips the carve on
    exactly the dumps that carry an oracle, so no run anywhere ever compares
    the two. Lifting it is confined to the flag, and the default-path twin
    below is what pins that.
    """

    def test_a_satisfied_table_still_carves_under_verification(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facts = _facts(
            symbols={"kfree": 0xFFFF_FFFF_8100_0000},
            entry_count=1,
            va_pa_delta=None,
        )
        result = _merge(
            monkeypatch,
            {"init_task": 1},
            missing=[],
            carve=lambda *a, **k: (facts, None),
            config=_VERIFY,
        )

        assert result.ksymtab is facts
        assert "ksymtab" in result.timings

    def test_the_default_path_is_untouched(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _boom(*a: Any, **k: Any) -> Any:
            raise AssertionError("carve_ksymtab must not be called")

        result = _merge(monkeypatch, {"init_task": 1}, missing=[], carve=_boom)

        assert KSYMTAB_VERIFICATION_KEY not in result.metadata


class TestVerificationLiftsTheSuppliableGate:
    """Both gates must lift, not just the cost gate.

    Under verification `missing` is routinely empty, and
    ``KSYMTAB_SUPPLIABLE.intersection([])`` is empty with it. Lifting only the
    cost gate would therefore leave the BTF branch -- the only caller that
    passes ``require_suppliable`` -- shut on precisely the kallsyms-complete
    dumps the comparison exists for. A test that only exercised the no-BTF
    branch would not see it.
    """

    def test_an_unexportable_gap_still_carves_under_verification(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facts = _facts(
            symbols={"kfree": 0xFFFF_FFFF_8100_0000},
            entry_count=1,
            va_pa_delta=None,
        )
        result = _merge(
            monkeypatch,
            {"init_task": 1},
            # The measured unexportable set from `debian-12_6.1.0-28-arm64`.
            missing=["_text", "clear_idx", "log_buf"],
            carve=lambda *a, **k: (facts, None),
            require_suppliable=True,
            config=_VERIFY,
        )

        assert result.ksymtab is facts

    def test_the_narrowed_gate_still_closes_by_default(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _boom(*a: Any, **k: Any) -> Any:
            raise AssertionError("carve_ksymtab must not be called")

        result = _merge(
            monkeypatch,
            {"init_task": 1},
            missing=["_text", "clear_idx", "log_buf"],
            carve=_boom,
            require_suppliable=True,
        )

        assert result.ksymtab is None


class TestExportVerificationRecord:
    """Exports are scored against kallsyms in the de-shifted link frame."""

    def test_an_agreeing_export_is_recorded_with_no_disagreement(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facts = _facts(
            symbols={"printk": 0x1000, "kfree": 0x2000},
            entry_count=2,
            va_pa_delta=None,
        )
        result = _merge(
            monkeypatch,
            {"printk": 0x1000},
            missing=[],
            carve=lambda *a, **k: (facts, None),
            config=_VERIFY,
        )

        exports = result.metadata[KSYMTAB_VERIFICATION_KEY]["exports"]
        assert exports["frame"] == VERIFICATION_FRAME_LINK
        assert exports["oracle"] == {"printk": 0x1000}
        assert exports["carved"] == {"printk": 0x1000, "kfree": 0x2000}
        assert exports["disagreements"] == []

    def test_a_wrong_export_is_named(self, monkeypatch: pytest.MonkeyPatch) -> None:
        facts = _facts(
            symbols={"printk": 0x9999},
            entry_count=1,
            va_pa_delta=None,
        )
        result = _merge(
            monkeypatch,
            {"printk": 0x1000},
            missing=[],
            carve=lambda *a, **k: (facts, None),
            config=_VERIFY,
        )

        disagreements = result.metadata[KSYMTAB_VERIFICATION_KEY]["exports"]["disagreements"]
        assert len(disagreements) == 1
        assert "printk" in disagreements[0]

    def test_recall_comes_from_kallsyms_own_slots(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The expected set is the kernel's, not a corpus constant.

        `__ksymtab_kfree` says this kernel exports `kfree` whatever the carve
        found, so a carve that named only `printk` has missed one.
        """
        facts = _facts(
            symbols={"printk": 0x1000},
            entry_count=1,
            va_pa_delta=None,
        )
        result = _merge(
            monkeypatch,
            {"printk": 0x1000, "__ksymtab_printk": 0x8000, "__ksymtab_kfree": 0x800C},
            missing=[],
            carve=lambda *a, **k: (facts, None),
            config=_VERIFY,
        )

        exports = result.metadata[KSYMTAB_VERIFICATION_KEY]["exports"]
        assert exports["expected_total"] == 2
        assert exports["missed_total"] == 1
        assert exports["missed_sample"] == ["kfree"]


class TestExportRecordIsTakenBeforeAdoption:
    """The record must not read back what the merge it precedes wrote.

    Taken below `_adopt_gap_symbols`, every name the carve contributed would
    appear in both halves and score `exact` against itself -- a perfect run,
    reported by a comparison that compared nothing.
    """

    def test_a_carved_name_kallsyms_lacks_is_not_an_oracle(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facts = _facts(
            symbols={"kfree": 0x2000},
            entry_count=1,
            va_pa_delta=None,
        )
        symbols = {"printk": 0x1000}
        result = _merge(
            monkeypatch,
            symbols,
            missing=[],
            carve=lambda *a, **k: (facts, None),
            config=_VERIFY,
        )

        exports = result.metadata[KSYMTAB_VERIFICATION_KEY]["exports"]
        # The merge did happen -- this is the state the record was taken above.
        assert symbols["kfree"] == 0x2000
        assert "kfree" in exports["carved"]
        assert "kfree" not in exports["oracle"]


class TestPercpuVerificationFrame:
    """Per-CPU offsets are compared unshifted, and selected by class.

    A slide does not apply to a byte offset into `.data..percpu`. De-shifting
    either half would be a silent no-op on x86_64 below 6.14, where
    `__per_cpu_start` is zero, and wrong everywhere else -- so the case runs
    with a deliberately non-zero slide.
    """

    def test_a_slide_touches_neither_half(self, monkeypatch: pytest.MonkeyPatch) -> None:
        facts = _facts(
            symbols={},
            entry_count=1,
            va_pa_delta=None,
            percpu_symbols=MappingProxyType({"current_task": 0x1AD00}),
        )
        result = _merge(
            monkeypatch,
            {"current_task": 0x1AD00},
            missing=[],
            carve=lambda *a, **k: (facts, None),
            kaslr_shift=0x1000_0000,
            classes={"current_task": AddressClass.PERCPU_OFFSET},
            config=_VERIFY,
        )

        percpu = result.metadata[KSYMTAB_VERIFICATION_KEY]["percpu"]
        assert percpu["frame"] == AddressClass.PERCPU_OFFSET.value
        assert percpu["oracle"] == {"current_task": 0x1AD00}
        assert percpu["carved"] == {"current_task": 0x1AD00}
        assert percpu["disagreements"] == []
        assert percpu["frame_conflicts"] == []

    def test_a_kernel_va_under_a_percpu_name_is_a_frame_conflict(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Not a wrong answer -- a defect one tier upstream.

        Scoring it as a disagreement would blame the carve for a value some
        other tier put in the table under the wrong class.
        """
        facts = _facts(
            symbols={},
            entry_count=1,
            va_pa_delta=None,
            percpu_symbols=MappingProxyType({"current_task": 0x1AD00}),
        )
        result = _merge(
            monkeypatch,
            {"current_task": 0xFFFF_FFFF_8200_0000},
            missing=[],
            carve=lambda *a, **k: (facts, None),
            classes={"current_task": AddressClass.KERNEL_IMAGE},
            config=_VERIFY,
        )

        percpu = result.metadata[KSYMTAB_VERIFICATION_KEY]["percpu"]
        assert percpu["frame_conflicts"] == ["current_task"]
        assert percpu["oracle"] == {}
        assert percpu["disagreements"] == []

    def test_without_classes_the_value_predicate_decides(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The no-BTF branch passes `classes=None` and still must not guess.

        `_classify_one`'s own predicate applies instead: an absolute value on
        an architecture with `CONFIG_KALLSYMS_ABSOLUTE_PERCPU` is an offset,
        and a kernel VA is not.
        """
        facts = _facts(
            symbols={},
            entry_count=2,
            va_pa_delta=None,
            percpu_symbols=MappingProxyType({"current_task": 0x1AD00, "runqueues": 0x2BC40}),
        )
        result = _merge(
            monkeypatch,
            {"current_task": 0x1AD00, "runqueues": 0xFFFF_FFFF_8200_0000},
            missing=[],
            carve=lambda *a, **k: (facts, None),
            classes=None,
            config=_VERIFY,
        )

        percpu = result.metadata[KSYMTAB_VERIFICATION_KEY]["percpu"]
        assert percpu["oracle"] == {"current_task": 0x1AD00}
        assert percpu["frame_conflicts"] == ["runqueues"]

    def test_the_percpu_provenance_names_the_secondary_source(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        facts = _facts(
            symbols={},
            entry_count=1,
            va_pa_delta=None,
            percpu_symbols=MappingProxyType({"current_task": 0x1AD00}),
        )
        result = _merge(
            monkeypatch,
            {"current_task": 0x2BC40},
            missing=[],
            carve=lambda *a, **k: (facts, None),
            classes={"current_task": AddressClass.PERCPU_OFFSET},
            config=_VERIFY,
        )

        disagreements = result.metadata[KSYMTAB_VERIFICATION_KEY]["percpu"]["disagreements"]
        assert len(disagreements) == 1
        assert KSYMTAB_PERCPU_PROVENANCE in disagreements[0]
